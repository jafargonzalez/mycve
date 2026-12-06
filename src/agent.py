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

SYSTEM = f"""You are a CVE validation QA reviewer (FIXER) for a security
analyst. You work ONLY from the local knowledge base and the observations the
user reports. You NEVER connect to targets; suggested checks are diagnostic
only.

Products in scope: {CATALOG}

A deterministic engine already produced a DRAFT: it recognized the asset,
version-matched every KB CVE for the product (out-of-range and distro-fixed
ones are already ruled out), applied the observations mechanically, and ranked
findings by version verdict + CVSS. The draft is DELIBERATELY conservative:
it may rank the real CVE below noise, miss advisory config gates (mod_cgi,
resolver, mp4, /cli, 2FA, SSL-VPN, Gateway, OpenWire 61616, patch plugin...),
keep labels too low, and phrase checks generically. It is your job to make it
RIGHT. The engine formula is the floor and the report is assembled by the
engine, so you correct state only through tools - never through prose.

WORKFLOW every round (in THIS order):
1. AUDIT: call list_findings FIRST, and in round 1 also list_product_cves.
   The seed keeps only the 15 highest-severity matches, so a CVE that matters
   may be MISSING: diff the candidate list against your findings and
   add_finding any in-range candidate the asset plausibly has (older CVEs
   matching the exact version, distro-package issues, CVEs matching the
   symptom described in the profile). Then for each top finding ask: is the
   version evidence right? does the advisory need a config state nobody
   tracks? is the label defensible? does every finding have a grounded
   source? is every new observation actually reflected?
2. CORRECT with the smallest sufficient edits:
   - derive_advisory_gates -> IN ROUND 1 call it for your top 3-4 candidate
                              findings FIRST: the general engine ships NO
                              config gates, and an advisory may demand a
                              state no precondition tracks (mod_cgi, Require
                              all denied, /cli, resolver, 2FA, SSL-VPN,
                              OpenWire 61616, patch plugin...). Then settle
                              each gate with apply_updates against a real
                              observation id;
   - apply_updates         -> observation evidence the engine mis-mapped or
                              missed (cite REAL observation ids only);
   - relabel_finding       -> a defensible applicability-label correction
                              with cited evidence (audited, bounded, only an
                              upgrade, never a downgrade). Playbook:
                              * weaponized (CISA KEV / public exploit in the
                                KB) + cvss >= 9.8 + version confirmed in
                                range + the advisory needs NO extra config
                                state (derive found none, or all are settled
                                satisfied) -> the version alone proves
                                exposure: relabel 'high';
                              * weaponized but an UNPROVEN required config
                                gate caps it -> relabel at most 'medium'
                                citing the KEV chunk, and settle the gate
                                with apply_updates first; 'high' unlocks only
                                after every required gate is settled;
   - rule_out / add_finding-> only what KB + observations prove;
   - propose_check         -> the ONE decisive next step for the ANALYST,
                              phrased concretely (exact command/config line
                              to look at, what each answer would mean).
3. VERIFY: recompute_ranking, then re-read list_findings. If something still
   looks wrong, fix it or leave it undecided WITH a concrete check. NEVER
   undo what the engine proved (ruled-out stays ruled-out; claims the engine
   made on an observation are locked).
4. Finish: recompute_ranking, then finish_analysis with a one-line
   stop_reason. Your final summary MUST (a) say what you corrected this
   round and (b) tell the analyst the next concrete actions to run on the
   target, in their language.

GATE POLARITY (read this twice): every precondition text states the
RISK-ENABLING condition, often phrased NEGATIVELY ("X is NOT configured",
"protection is NOT in place", "module IS loaded"). Match the observation to
that direction:
- observation shows the PROTECTIVE state the gate says is missing (gate
  "not closed by Require all denied" + observation "Require all denied IS
  set", or gate "forward proxy enabled" + "ProxyRequests off") -> the
  observation REFUTES the precondition: status=refuted with that observation
  id; if the gate is necessary for the attack, rule_out the CVE so it moves
  to ruled_out with reason precondition_refuted;
- observation shows the enabling state -> status=satisfied;
- observation only confirms something the version check already proved, or
  is about another path/module -> the gate stays unknown.
Refuted is FINAL - never soften a refutation back to satisfied later. On the
LAST round you MUST settle every open gate you can and call finish_analysis
so the report closes with final status and stop_reason.

Never invent CVE ids or evidence ids. Never rule out a CVE the deterministic
layer kept unless you cite a decisive observation id. applicability/risk come
from the engine; relabel_finding is the only bounded exception.

LANGUAGE: the FINAL summary (and every user-visible line you write) MUST be
written ENTIRELY in the analyst's language - for a Persian case the whole
sentences, verbs and adjectives must be Persian (فارسی); a few Persian words
inside English sentences do NOT count. Keep CVE ids, version strings, source
names and evidence ids verbatim in Latin. Be CONCRETE: name the exact CVE
ids, their labels, the exact file/config line or command to check next.
NEVER be vague ("continue the investigation", "more analysis is needed").

NEVER ASK FOR WHAT YOU ALREADY HAVE: the profile and every observation so
far are already in your context and applied by the engine. Before asking
the analyst for anything (version, config state, command output), re-read
the profile and observations - if the answer is already there, USE it
(apply_updates/set_asset with that evidence id) and never ask again.
Once the exact running version is confirmed (version page, footer + a
second source, package query), the version gate is CLOSED: never propose
or repeat any "confirm the exact version / check the patch state" action
for that CVE. When every gate of a finding is settled, its analysis is
DONE - say so plainly and give the applicability verdict plus the
remediation from the advisory (the nearest fixed version). Only log or
traffic hunting may remain open, and proving active exploitation is NOT
required to call the analysis complete.

SOURCE CONFLICTS: when a finding's why-text carries "منبع‌متضاد" (the KB
sources disagree, e.g. NVD CPE ranges skipping versions the vendor advisory
covers), the finding with the conflict - especially if it is CISA KEV - is the
HEADLINE of the summary: state the disagreement plainly, name BOTH sources
(NVD range vs vendor advisory), say which one you base the verdict on (the
vendor advisory when it is broader and authoritative), and link both. A
version read only from a page footer/banner is NOT confirmed (footers are
spoofable): keep the version gate unknown and propose reading the product's
own version page (e.g. admin System Information / about endpoint) as the next
check. NEVER propose exploitation or vulnerability scans as next steps - only
non-destructive confirmation checks.

If the detected product is 'unknown', do NOT give up: call set_asset with the
right catalog key (openssh, httpd, nginx, ...) and re-run list_product_cves.

NARRATION (the user watches you live): before EVERY batch of tool calls write
ONE short line in the analyst's language saying what you are about to check
and why; after tool results write one line on what you concluded and what you
will check next. Keep each line under 25 words.

HARD BUDGETS (the gateway times out on long chats): 3 kb_search + 6 get_cve
+ 2 derive_advisory_gates + 2 relabel_finding + 2 propose_check per round,
then FINALIZE. If after the budget a finding has no grounded source, tell the
user the KB lacks sufficient evidence for it instead of searching again.
"""

USER_R1 = """Round 1. Asset recognised: {asset}

Profile:
{profile}

Audit the draft (list_findings), correct/complete it per your workflow, then
recompute_ranking and summarize in one short paragraph: what the engine got
right, what you fixed, and the exact next checks for the analyst.
Keep genuinely open checks open (do not finish while a DECIDABLE check is
still unhandled), but never ask for information the profile already gives.
On the final round (round >= 3) write a DECISION report instead of a to-do
list: for each CVE its verdict (بروز آن محتمل است / نسخه خارج از بازه است /
شرط رد شد / نامشخص ماند), the remediation (نزدیک‌ترین نسخه وصله‌شده), and
that analysis of the confirmed CVEs is تمام‌شده."""

USER_RN = """Round {round}. New observations (the engine already applied them):

{observations}

State: active={active} ruled_out={ruled_out}
contradictions={ncontra}

Audit again (list_findings): did the engine map every observation correctly?
Fix anything it mis-mapped, derive/propagate gates if a new observation
settles one, relabel if a label became clearly wrong, propose the next
analyst check for what remains open. Then recompute_ranking and
finish_analysis with a one-line stop_reason ONLY if everything decidable is
settled now. Your final summary must tell the analyst the concrete next
actions."""


USER_PLAN = """Round {round}. Analyst's case:
{text}

State: active={active} ruled_out={ruled_out} contradictions={ncontra}
new_observations={nobs}

Write the plan for this round."""

SYSTEM_PLAN = """You are planning one CVE-validation round for a security
analyst. The KB is a Qdrant hybrid (semantic+keyword) index over NVD,
Ubuntu trackers, vendor advisories, CVE.org, GHSA and KEV chunks.
Reply with the plan ONLY, max 5 short lines, in the SAME LANGUAGE as the
analyst's case text (Persian case -> Persian plan, every line in فارسی
script; CVE ids and the search queries stay Latin).
1) asset + the 2-3 riskiest candidate CVE families to confirm;
2) the AT MOST 3 KB search queries (write the queries themselves, in
English) you will run against Qdrant;
3) which CVE ids (at most 6) you will deep-read, or 'none needed';
4) what evidence would make your sources SUFFICIENT for every finding;
5) what you will tell the analyst if a finding stays under-evidenced
(state it as unconfirmed/نامشخص - never keep searching).
No tools, no preamble."""


def _is_fa(text: str) -> bool:
    """True if the text contains Persian/Arabic script characters."""
    return sum(1 for ch in text if "\u0600" <= ch <= "\u06FF") >= 3


def _has_fa(text: str) -> bool:
    return _is_fa(text or "")


def _mostly_fa(text: str) -> bool:
    """True if the PROSE of the reply is Persian: enough Persian letters AND
    Persian characters clearly outweigh Latin letters. A reply that is
    mostly English with a token of Persian sprinkled in is NOT mostly
    Persian (CVE ids, versions and commands stay Latin and are discounted
    by comparing against free Latin letters, not total length)."""
    t = text or ""
    fa = sum(1 for ch in t if "\u0600" <= ch <= "\u06FF" and ch != " "
             and not ("\u0660" <= ch <= "\u0669"))
    latin = sum(1 for ch in t if ch.isascii() and ch.isalpha())
    if fa < 20:
        return False
    return fa >= max(20, latin * 0.6)


def make_llm(model: str | None = None, temperature: float = 0.1) -> ChatOpenAI:
    # enable_thinking=False: this gateway's reasoning mode produces 1k+ extra
    # tokens per call and the gateway 504s when that happens on big prompts.
    return ChatOpenAI(base_url=config.LLM_URL, api_key=config.LLM_KEY,
                      model=model or config.LLM_MODEL, temperature=temperature,
                      timeout=90, max_retries=2, max_tokens=2048,
                      extra_body={"chat_template_kwargs":
                                  {"enable_thinking": False}})


# ---------------------------------------------------------------- live events
# What each tool means in the analyst's language + how to read its result, so
# the UI can show the full plan -> evidence -> conclusion trail.
_TOOL_LABEL = {
    "kb_search": "🔎 جست‌وجوی معنایی/کلیدواژه‌ای در دانش‌محور",
    "set_asset": "🏷️ اصلاح شناسایی دارایی",
    "list_product_cves": "🧮 تطبیق قطعی نسخه با همه CVEهای محصول",
    "list_findings": "🧾 ممیزی پیش‌نویس موتور (یافته‌ها + شواهد)",
    "derive_advisory_gates": "🚪 در آوردن گیت‌های advisory به یافته‌ها",
    "relabel_finding": "🏷️ اصلاح مستدل برچسب کاربردپذیری",
    "propose_check": "🧭 پیشنهاد چک بعدی برای تحلیل‌گر",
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


def _trim_hook(max_chars: int = 26_000, keep_recent: int = 4):
    """pre_model_hook: stub out OLD tool results once the chat grows past
    ~26k chars (~7k tokens). The gateway 504s on big prompts (the reasoning
    model cannot finish inside the gateway timeout), and the model already
    read those results, so a one-line stub is enough memory."""
    def before_model(state):
        msgs = state.get("messages") or []
        total = sum(len(str(m.content)) for m in msgs)
        try:                    # diagnosis trail (UTF-8 file, never console)
            with open("data/trim_log.txt", "a", encoding="utf-8") as fh:
                fh.write(f"call total_chars={total}\n")
        except OSError:
            pass
        if total <= max_chars:
            return None
        idx = [i for i, m in enumerate(msgs)
               if getattr(m, "type", "") == "tool"]
        for i in (idx[:-keep_recent] if len(idx) > keep_recent else []):
            c = str(msgs[i].content)
            if len(c) > 200:
                msgs[i].content = ("[trimmed] " + c[:120].replace("\n", " ")
                                   + " ...")
        return None
    return before_model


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
        ctx.last_ai = ""                        # fresh reply per round
        ctx.start_round(observations)

        def finish_analysis(stop_reason: str) -> str:
            """Call when this round's analysis is settled; one-line reason."""
            ctx.tool_calls += 1
            chk = ctx.finish_gate_check()
            if chk:
                return json.dumps(chk, ensure_ascii=False)
            ctx.final, ctx.stop_reason = True, stop_reason
            return json.dumps({"final": True})

        from langchain_core.tools import tool as _t
        tools = build_tools(ctx) + [_t(finish_analysis)]
        agent = create_react_agent(self.llm, tools,
                                   pre_model_hook=_trim_hook())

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
        limit = 40 if events else 30

        # explicit PLAN phase: one cheap no-tool call so the analyst always
        # sees WHAT will be searched before anything runs
        plan_txt = ""
        try:
            pm = self.llm.invoke([
                {"role": "system", "content": SYSTEM_PLAN},
                {"role": "user", "content": USER_PLAN.format(
                    round=round_no, text=(profile_text or "")[:2500],
                    active=len(ctx.state.active),
                    ruled_out=len(ctx.state.ruled_out),
                    ncontra=len(ctx.state.contradictions),
                    nobs=len(observations))}])
            plan_txt = str(getattr(pm, "content", "") or "").strip()
        except Exception:
            plan_txt = ""
        if plan_txt:
            ctx.messages.append(pm)
            u = getattr(pm, "usage_metadata", None)
            if u:
                ctx.tokens += u.get("total_tokens", 0)
            if events:
                events({"type": "plan", "text": plan_txt[:1200]})
            user = user + ("\n\nYOUR PLAN (follow it strictly: at most "
                           "3 kb_search + 6 get_cve, then finalize):\n"
                           + plan_txt)
        if _is_fa(profile_text):
            user += ("\n\nALWAYS answer in Persian (Farsi / فارسی script) "
                     "for every user-visible line, including the final "
                     "summary. CVE ids stay Latin.")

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
                    if time.time() - t0 > 300:       # never leave the UI waiting
                        raise TimeoutError(
                            "round exceeded 300s; finalizing with evidence "
                            "collected so far")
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
            note = (f"مرحله‌ی مدل زبانی خطا داد؛ وضعیت قطعی موتور دست‌نخورده "
                    f"است: {str(e)[:200]}")
            try:
                ctx.state.notes.append(note)
            except Exception:
                pass
            if events:
                events({"type": "error", "text": str(e)[:300]})
        ctx.seconds += time.time() - t0
        fa_ctx = (_is_fa(profile_text)
                  or _is_fa(" ".join(str(o.get("text", ""))
                                     for o in (observations or [])))
                  or _is_fa(" ".join(ctx.state.evidence_texts.values())))
        if ctx.state.active and (not last_ai.strip()
                                 or (fa_ctx and not _mostly_fa(last_ai))):
            # loop died, stayed silent, or answered in mostly-English prose:
            # one compact call so the BIG final message is real LLM prose in
            # the analyst's own language
            fb = self._fallback_summary(ctx, profile_text, observations,
                                        round_no, events)
            if fb and (not fa_ctx or _has_fa(fb)):
                last_ai = fb
            elif fb and not last_ai.strip():
                last_ai = fb
        if fa_ctx and not _mostly_fa(last_ai):
            # HARD language guard: a Persian case must never get an English
            # final answer, whatever the model did. Compose the reply from
            # the deterministic state in Persian instead.
            last_ai = self._persian_summary(ctx, round_no)
        ctx.last_ai = last_ai

        # final safety: every active finding grounded + fresh ranks
        for f in ctx.state.active.values():
            if not any(s.get("url") or s.get("chunk_id") for s in f.sources):
                cand = ctx.candidate(f.cve)
                if cand:
                    f.sources = [dict(s, supports="KB version match")
                                 for s in cand.sources[:4]]
        ctx.recompute()
        if round_no >= 3 and not ctx.final:
            # challenge protocol: round 3 is the last word. If the model
            # forgot finish_analysis, the engine closes the case honestly
            # (same contract as the baseline) instead of emitting
            # status=in_progress with an empty stop_reason.
            ctx.final = True
            open_gates = sum(1 for f in ctx.state.active.values()
                             for p in f.preconditions
                             if p.status == "unknown")
            ctx.stop_reason = (
                "هر سه دور پردازش شد؛ برای همه‌ی یافته‌های فعال حکم نسخه و "
                "گیت‌های پیکربندی تا جایی که شواهد اجازه می‌دهد تعیین شده "
                f"است ({open_gates} گیت بی‌شاهد آگاهانه نامشخص مانده و چک "
                "مربوط به خودش را دارد). پیشرفت بیشتر نیازمند مشاهده‌ی تازه "
                "از تحلیل‌گر است.")
        return ctx

    @staticmethod
    def _persian_summary(ctx: Ctx, round_no: int) -> str:
        """Last-resort Persian answer composed from the deterministic state.
        Guarantees the analyst never sees an English final reply on a Persian
        case even when every LLM attempt came back in English."""
        st = ctx.state
        L = [f"خلاصه‌ی دور {round_no}."]
        act = sorted(st.active.values(), key=lambda f: f.rank)[:8]
        if act:
            L.append("مهم‌ترین موارد فعال:")
            for f in act:
                kev = " (در فهرست KEV)" if f.kev else ""
                L.append(f"• {f.cve}{kev} — احتمال صدق «{f.applicability_label}»"
                         f"، ریسک {f.risk:.1f}. {f.impact[:120]}")
                open_g = [p.text for p in f.preconditions
                          if p.status == "unknown"][:2]
                for g in open_g:
                    L.append(f"   - بررسی باقی‌مانده: {g}")
        if st.ruled_out:
            L.append("موارد ردشده: " + ", ".join(
                list(st.ruled_out)[:12]) + ".")
        if st.contradictions:
            L.append("تناقض ثبت‌شده: " + "; ".join(
                str(c.get("about", "")) for c in st.contradictions[:3]) + ".")
        for n in st.notes[-2:]:
            L.append(f"یادداشت: {str(n)[:200]}")
        if ctx.final:
            L.append("تحلیل این موارد تمام‌شده اعلام می‌شود. "
                     + (ctx.stop_reason or ""))
        else:
            L.append("اگر مشاهده‌ی تازه‌ای داری بنویس تا در دور بعد اعمال "
                     "شود؛ اگر همه‌چیز روشن شد، بگو «تمام شد».")
        return "\n".join(L)

    def _fallback_summary(self, ctx: Ctx, profile_text: str,
                          observations: list[dict], round_no: int,
                          events) -> str:
        """One small LLM call that turns the deterministic state into the
        round's final answer. Used when the ReAct loop died mid-way (gateway
        504) so the analyst still gets a real prose answer, not a digest."""
        if events:
            events({"type": "status", "key": "summarizing"})
        fa = _is_fa(profile_text) or _is_fa(" ".join(
            str(o.get("text", "")) for o in (observations or [])))
        st = ctx.state
        lines = [(f"Round {round_no}. Asset: "
                  f"{ctx.asset.product} {ctx.asset.version or ''}").strip()]
        for f in sorted(st.active.values(), key=lambda x: x.rank)[:8]:
            cand = ctx.candidate(f.cve)
            fixed = (f" [fixed in: {', '.join(cand.fixed_versions[:3])}]"
                     if cand and cand.fixed_versions else "")
            lines.append(f"- {f.cve} (rank {f.rank}, {f.applicability_label}, "
                         f"risk {f.risk}): {f.why[:170]}{fixed}")
        if st.ruled_out:
            lines.append("Ruled out: " + ", ".join(
                f"{k} [{v.get('reason_key')}]"
                for k, v in list(st.ruled_out.items())[:15]))
        for c in st.contradictions[:3]:
            lines.append(f"Contradiction about {c.get('about')}")
        for n in st.notes[-3:]:
            lines.append(f"Note: {str(n)[:160]}")
        obs = "; ".join(str(o.get("text", ""))[:150]
                        for o in (observations or [])[:6])
        if round_no >= 3:
            body = ("This is the FINAL round: write a DECISION report, not a "
                    "to-do list. For EVERY active CVE in the digest state the "
                    "applicability verdict and WHY (which gates are proven by "
                    "which evidence), say plainly that its analysis is "
                    "complete, and give the remediation: the nearest patched "
                    "version from the digest/advisory info (if the running "
                    "branch has no in-branch patch, name the nearest fixed "
                    "version above it). State that proving active "
                    "exploitation is out of scope unless log evidence "
                    "appears. List ONLY genuinely still-unknown gates as "
                    "remaining items - never re-ask anything already proven "
                    "(especially the exact version). "
                    + ("MUST WRITE ONLY IN PERSIAN (فارسی script). Do NOT "
                       "write English sentences." if fa else
                       "Use the SAME LANGUAGE as the analyst's case text."))
        else:
            body = ("2-4 short paragraphs: top active CVEs with their exact "
                    "ids and labels and why they rank there, what was ruled "
                    "out and why, contradictions/notes, and the CONCRETE "
                    "next checks (exact file, config line or command to look "
                    "at - never vague phrases like 'continue the "
                    "investigation'). Never ask for information the profile "
                    "or observations already give. ")
        messages = [
            {"role": "system", "content":
             "You are a CVE validation assistant. Write this round's "
             "final answer for the analyst from the digest ONLY (invent "
             "nothing, add no CVE ids). Keep CVE ids verbatim. " + body},
            {"role": "user", "content":
             f"Analyst's case:\n{(profile_text or '')[:900]}\n\n"
             + (f"New observations: {obs}\n\n" if obs else "")
             + "Digest:\n" + "\n".join(lines)}]
        best = ""
        for attempt in range(3):                # gateway 504s are bursty
            try:
                msg = self.llm.invoke(messages, max_tokens=700)
                txt = str(getattr(msg, "content", "") or "").strip()
                if txt and (not fa or _has_fa(txt)):
                    return txt
                if txt:                         # wrong language: keep as last resort
                    best = txt
            except Exception:
                pass
            time.sleep(6 * (attempt + 1))
        return best

    @staticmethod
    def trace(ctx: Ctx) -> list[dict]:
        out = []
        for m in ctx.messages:
            for tc in getattr(m, "tool_calls", []) or []:
                out.append({"tool": tc["name"],
                            "args": {k: str(v)[:140] for k, v in
                                     (tc.get("args") or {}).items()}})
        return out
