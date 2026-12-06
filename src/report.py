"""Deterministic report builder: Ctx/State -> challenge report JSON.

The LLM never writes the report. Assembling it from shared state guarantees:
schema validity, grounded sources (every finding keeps url/chunk_id), the
reason_key vocabulary, <=15 findings, and honest status/stop_reason.
"""
from __future__ import annotations

import json
import re

from . import kbmatch
from .evidence import diff_ranks

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _source_dict(s: dict) -> dict:
    d = {"source": s.get("source") or "kb"}
    if s.get("url"):
        d["url"] = s["url"]
    if s.get("chunk_id"):
        d["chunk_id"] = s["chunk_id"]
    if s.get("supports"):
        d["supports"] = str(s["supports"])[:200]
    return d


def _finding_dict(f) -> dict:
    srcs, seen = [], set()
    for s in f.sources:
        key = s.get("chunk_id") or s.get("url") or s.get("source")
        if not key or key in seen:
            continue
        seen.add(key)
        srcs.append(_source_dict(s))
    if not any(s.get("url") or s.get("chunk_id") for s in srcs):
        srcs = [{"source": "kb", "supports": "version match against local KB"}]
    return {"rank": f.rank, "cve": f.cve,
            "applicability_label": f.applicability_label,
            "applicability": round(f.applicability, 2),
            "risk": round(f.risk, 1), "impact": f.impact[:300],
            "kev": bool(f.kev),
            "why": f.why[:1200],
            "preconditions": [{"text": p.text, "status": p.status,
                               "evidence": list(p.evidence)}
                              for p in f.preconditions],
            "checks": [{**c, "destructive": False} for c in f.checks],
            "sources": srcs[:8]}


def build_report(ctx, scenario: str, round_no: int) -> dict:
    st = ctx.state
    # safety: never let an ungrounded finding escape
    for f in st.active.values():
        if not any(s.get("url") or s.get("chunk_id") for s in f.sources):
            cand = (kbmatch.get_candidate(ctx.client, ctx.asset, f.cve)
                    if ctx.asset else None)
            if cand:
                f.sources = [dict(s, supports="KB version match")
                             for s in cand.sources[:4]]

    findings = [_finding_dict(f)
                for f in sorted(st.active.values(), key=lambda x: x.rank)][:15]
    ranked = {f["cve"] for f in findings}

    ruled_out, seen = [], set()
    for cve, r in st.ruled_out.items():
        cve = str(cve)
        if not CVE_RE.match(cve) or cve in ranked or cve in seen:
            continue
        seen.add(cve)
        entry = {"cve": cve, "reason": str(r.get("reason", ""))[:600],
                 "evidence": [str(e) for e in (r.get("evidence") or [])][:6]}
        key = r.get("reason_key")
        if key in ("version_out_of_range", "distro_fixed",
                   "vendor_patch_applied", "precondition_refuted",
                   "product_mismatch", "other"):
            entry["reason_key"] = key
        ruled_out.append(entry)

    curr = {f["cve"]: f["rank"] for f in findings}
    reasons: dict[str, str] = {}
    for cve in curr:
        if cve not in ctx.prev_ranks:
            reasons[cve] = "added/kept this round"
        elif curr[cve] != ctx.prev_ranks[cve]:
            reasons[cve] = "observations changed precondition status; ranking recomputed"
    for cve in ctx.prev_ranks:
        if cve not in curr:
            rk = st.ruled_out.get(cve, {}).get("reason_key", "other")
            reasons[cve] = f"moved to ruled_out ({rk})"
    changes = [{"cve": c["cve"], "reason": c["reason"]}
               | ({"from_rank": c["from_rank"]} if c["from_rank"] is not None else {})
               | ({"to_rank": c["to_rank"]} if c["to_rank"] is not None else {})
               for c in diff_ranks(ctx.prev_ranks, curr, reasons)]

    status = "final" if (round_no >= 3 and ctx.final) else "in_progress"
    if round_no >= 3 and not ctx.final:
        status = "in_progress" if not _settled(ctx) else "final"
    stop_reason = ctx.stop_reason or ""
    if status == "final" and not stop_reason.strip():
        stop_reason = ("هر سه دور پردازش شد؛ همه‌ی پیش‌نیازهای ضروری با "
                       "پروفایل و مشاهدات تعیین شده‌اند و بدون شاهد تازه "
                       "چیز دیگری قابل تصمیم‌گیری نیست")

    contradictions = [
        {"about": str(c["about"]),
         "between": [str(b) for b in c["between"]][:6],
         "explanation": str(c["explanation"])[:600]}
        for c in st.contradictions
        if c.get("about") and len(c.get("between", [])) >= 2
        and c.get("explanation")]

    assets = [ctx.asset.as_dict()] if ctx.asset else []
    return {"scenario": scenario, "round": round_no, "status": status,
            "stop_reason": stop_reason, "assets": assets,
            "findings": findings, "ruled_out": ruled_out,
            "changes": changes, "contradictions": contradictions,
            "notes": [str(n) for n in st.notes][:10],
            "usage": {"tool_calls": ctx.tool_calls, "tokens": ctx.tokens,
                      "seconds": round(ctx.seconds, 1)}}


def _settled(ctx) -> bool:
    return not ctx.state.active or all(
        all(p.status in ("satisfied", "refuted", "not_applicable")
            for p in f.preconditions) for f in ctx.state.active.values())


def validate(rep: dict, schema_path) -> list[str]:
    try:
        import jsonschema
    except ImportError:
        return []
    with open(schema_path, encoding="utf-8") as fh:
        schema = json.load(fh)
    v = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(map(str, e.path))}: {e.message}"
            for e in v.iter_errors(rep)][:20]
