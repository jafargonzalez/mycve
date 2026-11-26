"""Agentic RAG analyzer (LangGraph ReAct) over the Qdrant KB.

The LLM plans and refines; the deterministic engine (src.tools.Ctx) seeds each
round (asset, version verdicts, derived preconditions, observation effects) and
the report is assembled from shared state (src.report), so it is always
schema-valid, grounded, and contains no CVE outside the KB.
"""
from __future__ import annotations

import json
import time
import warnings

warnings.filterwarnings("ignore", message=".*create_react_agent.*")

from langchain_core.messages import HumanMessage
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from . import config
from .assets import recognize
from .tools import Ctx, build_tools

CATALOG = "\n".join(
    f"- {p.key}: {p.name}" for p in
    __import__("src.products", fromlist=["PRODUCTS"]).PRODUCTS)

SYSTEM = f"""You are a CVE identification & validation assistant for a security
analyst. You work ONLY from the local knowledge base and the observations the
user reports. You NEVER connect to targets; suggested checks are diagnostic
only.

Products in scope: {CATALOG}

The system ALREADY did, before you woke up, deterministically:
- recognized the asset (shown below);
- version-matched every KB CVE for the product (out-of-range and distro-fixed
  ones are already ruled out);
- created findings with a version precondition plus preconditions derived from
  advisory text (mod_cgi, resolver, mp4, /cli, 2FA, SSL-VPN, Gateway,
  OpenWire 61616, patch plugin...), each with a non-destructive check;
- applied the new observations (dpkg package versions, upgrades, keyword
  claims, exposure risk effects, contradictions).

Your job:
1. Review with list_product_cves / get_cve. If a real precondition is MISSING
   from a finding, add it with add_finding (reuse the finding; give the same
   token if a derived precondition fits).
2. If an observation settles a precondition the engine could not map, call
   apply_updates with the precondition token. "resolve": true ONLY when the
   analyst VERIFIED a fix/workaround (checked it themselves). An unverified
   hearsay claim ("the admin says...") must NOT resolve anything - keep the
   CVE active and add a note.
3. Signs outside CVE status (audit-log anomalies, past-compromise hints) must
   be in notes (they may already be - do not duplicate).
4. Improve `why` texts where they need product context (never argue with the
   computed applicability/risk).
5. Finish: recompute_ranking, then finish_analysis with a one-line stop_reason
   ONLY when this round truly settled everything decidable. Do not call
   finish_analysis in round 1 or 2 unless nothing is left to check.

Never invent CVE ids. Never rule out a CVE the deterministic layer kept.
applicability/risk are computed by the system - leave them alone.

LANGUAGE: always write your final summary and every note/check text in the
SAME LANGUAGE as the analyst's input text (Persian input -> Persian output).
Keep CVE ids, version strings, source names and evidence ids verbatim in Latin.
If the detected product is 'unknown', do NOT give up: call set_asset with the
right catalog key (openssh, httpd, nginx, ...) and re-run list_product_cves.
"""

USER_R1 = """Round 1. Asset recognised: {asset}

Profile:
{profile}

Review the seeded findings (list_product_cves / get_cve), fix any missing
precondition or source, then recompute_ranking and summarize in one short
paragraph. Do not finish yet if checks remain open."""

USER_RN = """Round {round}. New observations (the engine already applied them):

{observations}

State: active={active} ruled_out={ruled_out}
contradictions={ncontra}

Refine: apply_updates for anything the engine could not map, add missing
notes, recompute_ranking. Then finish_analysis with a one-line stop_reason
ONLY if everything decidable is settled now."""


def make_llm(model: str | None = None, temperature: float = 0.1) -> ChatOpenAI:
    return ChatOpenAI(base_url=config.LLM_URL, api_key=config.LLM_KEY,
                      model=model or config.LLM_MODEL, temperature=temperature,
                      timeout=180, max_retries=2)


# ---------------------------------------------------------------- live events
# What each tool means in the analyst's language + how to read its result, so
# the UI can show the full plan -> evidence -> conclusion trail.
_TOOL_LABEL = {
    "kb_search": "🔎 جست‌وجوی معنایی/کلیدواژه‌ای در دانش‌محور",
    "set_asset": "🏷️ اصلاح شناسایی دارایی",
    "list_product_cves": "🧮 تطبیق قطعی نسخه با همه CVEهای محصول",
    "get_cve": "📖 بررسی کامل یک CVE در دانش‌محور",
    "read_chunks": "📄 خواندن متن دقیق تکه‌های منبع",
    "add_finding": "➕ ثبت یافته‌ی جدید",
    "apply_updates": "🔧 اعمال مشاهده به پیش‌نیازها",
    "rule_out": "🚫 کنار گذاشتن یک CVE",
    "recompute_ranking": "♻️ محاسبه‌ی دوباره‌ی کاربردپذیری/ریسک/رتبه",
    "finish_analysis": "🏁 بستن تحلیل این دور",
}


def _jarg(args: dict) -> str:
    """Human one-liner of the tool arguments (the query actually used)."""
    if not args:
        return ""
    for k in ("query", "cve_id", "product_key", "chunk_ids", "reason_key"):
        if args.get(k):
            return str(args[k])[:160]
    if args.get("preconditions_json"):
        return str(args.get("why") or "")[:120]
    if args.get("updates_json"):
        return str(args["updates_json"])[:160]
    if args.get("stop_reason"):
        return str(args["stop_reason"])[:160]
    return json.dumps({k: str(v)[:60] for k, v in args.items()},
                      ensure_ascii=False)[:160]


def _tool_view(name: str, args: dict, content: str) -> dict:
    """{label, detail, summary, sources[]} for one completed tool call."""
    out = {"label": _TOOL_LABEL.get(name, f"⚙️ {name}"),
           "detail": _jarg(args), "summary": "", "sources": []}
    try:
        d = json.loads(content) if content else None
    except Exception:
        d = None
    if isinstance(d, dict) and d.get("error"):
        out["summary"] = f"خطا: {str(d['error'])[:140]}"
        return out
    if name == "kb_search" and isinstance(d, list):
        cvs, srcs = [], []
        for h in d:
            if h.get("cve") and h["cve"] not in cvs:
                cvs.append(h["cve"])
            if h.get("url") or h.get("chunk_id"):
                srcs.append({"cve": h.get("cve"), "source": h.get("source"),
                             "url": h.get("url"),
                             "chunk_id": h.get("chunk_id"),
                             "title": (h.get("title") or "")[:90]})
        out["summary"] = (f"{len(d)} تکه از {len(srcs)} منبع؛ CVEها: "
                          f"{', '.join(cvs[:8]) or '—'}"
                          + (" …" if len(cvs) > 8 else ""))
        out["sources"] = srcs[:8]
    elif name == "list_product_cves" and isinstance(d, dict):
        c = d.get("candidates") or []
        out["summary"] = (f"{len(c)} نامزد فعال، "
                          f"{d.get('ruled_out_already', 0)} از قبل کنار‌رفته؛ "
                          "بالا: " + ", ".join(x["cve"] for x in c[:6]))
        out["sources"] = [{"cve": x["cve"], "source": "kbmatch",
                           "title": (x.get("why") or "")[:90]} for x in c[:8]]
    elif name == "get_cve" and isinstance(d, dict):
        out["summary"] = (f"{d.get('cve')}: verdict={d.get('verdict')}"
                          f" cvss={d.get('cvss')} kev={bool(d.get('kev'))}"
                          f" distro={d.get('distro')}")
        out["sources"] = [{"cve": d.get("cve"), "source": s.get("source"),
                           "url": s.get("url"),
                           "chunk_id": s.get("chunk_id")}
                          for s in (d.get("sources") or [])[:6]]
    elif name == "read_chunks" and isinstance(d, list):
        ok = [h for h in d if not h.get("error")]
        out["summary"] = "خوانده شد: " + ", ".join(h.get("source") or "?"
                                                   for h in ok)[:160]
        out["sources"] = [{"cve": h.get("cve"), "source": h.get("source"),
                           "url": h.get("url"),
                           "chunk_id": h.get("chunk_id")} for h in ok][:8]
    elif name == "set_asset" and isinstance(d, dict):
        a = d.get("asset") or {}
        out["summary"] = (f"دارایی = {a.get('product')} "
                          f"{a.get('version') or ''} | seed={d.get('seeded')}")
    elif name == "recompute_ranking" and isinstance(d, dict):
        act = d.get("active")
        out["summary"] = (f"{len(act)} یافته فعال"
                          if isinstance(act, (list, dict))
                          else json.dumps(d, ensure_ascii=False)[:150])
    else:
        out["summary"] = str(content)[:170]
    return out


def _collect(ctx: Ctx, msgs: list) -> None:
    """Accumulate streamed/invoked messages (for trace + final reply) and
    count tokens exactly once per message."""
    known = {id(m) for m in ctx.messages}
    for m in msgs or []:
        if id(m) in known:
            continue
        ctx.messages.append(m)
        u = getattr(m, "usage_metadata", None)
        if u:
            ctx.tokens += u.get("total_tokens", 0)


class AgentRunner:
    def __init__(self, client, model: str | None = None, llm=None):
        self.client = client
        self.llm = llm or make_llm(model)

    def run_round(self, ctx: Ctx | None, profile_text: str,
                  observations: list[dict], round_no: int,
                  events=None) -> Ctx:
        """events: optional callable(dict) receiving live progress events
        (tool_start / tool_end / token) so the API can stream them."""
        if ctx is None:
            ctx = Ctx(self.client, recognize(profile_text), profile_text)
            ctx.seed_candidates()
        if events:
            events({"type": "status", "key": "seeded",
                    "active": list(ctx.state.active)[:25],
                    "ruled_out": len(ctx.state.ruled_out),
                    "asset": {"product": ctx.asset.product,
                              "version": ctx.asset.version}})
        ctx.round_no = round_no
        ctx.prev_ranks = {f.cve: f.rank for f in ctx.state.active.values()}
        ctx.final, ctx.stop_reason = False, ""
        ctx.start_round(observations)

        def finish_analysis(stop_reason: str) -> str:
            """Call when this round's analysis is settled; one-line reason."""
            ctx.tool_calls += 1
            ctx.final, ctx.stop_reason = True, stop_reason
            return json.dumps({"final": True})

        from langchain_core.tools import tool as _t
        tools = build_tools(ctx) + [_t(finish_analysis)]
        agent = create_react_agent(self.llm, tools)

        asset_brief = json.dumps(
            {"product": ctx.asset.product, "version": ctx.asset.version,
             "package_version": ctx.asset.package_version,
             "os": ctx.asset.os_name,
             "confidence": ctx.asset.confidence}, ensure_ascii=False)
        if round_no == 1:
            user = USER_R1.format(asset=asset_brief,
                                  profile=profile_text[:6000])
        else:
            obs = "\n".join(f"- OBSERVATION {o.get('id')}: {o.get('text')}"
                            for o in observations
                            if o.get("id") in
                            {k for k in ctx.state.evidence_texts} -
                            {k for k in ctx.seen_obs} or True)
            user = USER_RN.format(
                round=round_no,
                observations="\n".join(
                    f"- OBSERVATION {o.get('id')}: {o.get('text')}"
                    for o in observations),
                active=list(ctx.state.active),
                ruled_out={k: v["reason_key"]
                           for k, v in ctx.state.ruled_out.items()},
                ncontra=len(ctx.state.contradictions))

        t0 = time.time()
        res = {"messages": []}
        pending: dict[str, dict] = {}        # tool_call_id -> {name,args}
        last_ai = ""
        limit = 60 if events else 30
        try:
            if events:
                for ev in agent.stream(
                        {"messages": [HumanMessage(user)]},
                        config={"recursion_limit": limit},
                        stream_mode="updates"):
                    msgs = []
                    if isinstance(ev, dict):
                        for upd in ev.values():
                            if isinstance(upd, dict):
                                msgs += upd.get("messages") or []
                    for m in msgs:
                        mtype = getattr(m, "type", "")
                        # 1. the model's reasoning before acting = the plan
                        if mtype == "ai":
                            txt = str(getattr(m, "content", "") or "").strip()
                            if txt:
                                last_ai = txt
                                events({"type": "plan" if getattr(m, "tool_calls", None)
                                        else "thinking", "text": txt[:900]})
                            for tc in getattr(m, "tool_calls", []) or []:
                                nm = tc.get("name") or "?"
                                pending[tc.get("id") or nm] = {
                                    "name": nm, "args": tc.get("args") or {}}
                                events({"type": "tool_start", "tool": nm,
                                        "label": _TOOL_LABEL.get(nm, nm),
                                        "detail": _jarg(tc.get("args") or {}),
                                        "args": {k: str(v)[:200] for k, v in
                                                 (tc.get("args") or {}).items()}})
                        elif mtype == "tool":
                            nm = getattr(m, "name", "?") or "?"
                            info = pending.pop(getattr(m, "tool_call_id", ""),
                                               {"name": nm, "args": {}})
                            content = str(getattr(m, "content", "") or "")
                            v = _tool_view(nm, info["args"], content)
                            v["tool"] = nm
                            v["type"] = "tool_result"
                            v["ok"] = not content.startswith('{"error')
                            events(v)
                    _collect(ctx, msgs)
            else:
                res = agent.invoke({"messages": [HumanMessage(user)]},
                                   config={"recursion_limit": limit})
                _collect(ctx, res.get("messages") or [])
                for m in reversed(res.get("messages") or []):
                    if getattr(m, "type", "") == "ai" and \
                            str(getattr(m, "content", "")).strip():
                        last_ai = str(m.content)
                        break
        except Exception as e:
            note = f"LLM step failed; deterministic state stands: {str(e)[:200]}"
            try:
                ctx.state.notes.append(note)
            except Exception:
                pass
            if events:
                events({"type": "error", "text": str(e)[:300]})
        ctx.seconds += time.time() - t0
        ctx.last_ai = last_ai

        # final safety: every active finding grounded + fresh ranks
        for f in ctx.state.active.values():
            if not any(s.get("url") or s.get("chunk_id") for s in f.sources):
                cand = ctx.candidate(f.cve)
                if cand:
                    f.sources = [dict(s, supports="KB version match")
                                 for s in cand.sources[:4]]
        ctx.recompute()
        return ctx

    @staticmethod
    def trace(ctx: Ctx) -> list[dict]:
        out = []
        for m in ctx.messages:
            for tc in getattr(m, "tool_calls", []) or []:
                out.append({"tool": tc["name"],
                            "args": {k: str(v)[:140] for k, v in
                                     (tc.get("args") or {}).items()}})
        return out
