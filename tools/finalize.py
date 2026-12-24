"""ابزار finalize: امتیازدهی، رتبه‌بندی و اعمال قواعد پیش‌نیاز روی همه CVEها."""
from __future__ import annotations

from collections import Counter

from agent import analyzer

from . import common


def run(state: dict, tr: common.Trace):
    """ابزار امتیازدهی/رتبه‌بندی و اعمال قواعد پیش‌نیاز روی همه CVEها."""
    entry = yield from common.begin_step(
        tr, "finalize", "امتیازدهی، رتبه‌بندی و اعمال قواعد پیش‌نیاز",
        detail=f"{len(state['decisions'])} CVE",
        state_text="در حال محاسبه احتمال صدق/ریسک/امتیاز و رتبه‌بندی…",
        call=f"analyzer.finalize_decisions(n={len(state['decisions'])})")
    ranked = analyzer._finalize_decisions(
        state["decisions"], state["hits_by_cve"], state["asset"],
        observation=str(state.get("observation") or ""))
    state["finalized"] = True
    old_ranks = state.get("old_ranks") or {}
    for change in state.get("changes") or []:
        cve = str(change.get("cve") or "").upper()
        old_rank = old_ranks.get(cve)
        new_rank = (state["decisions"].get(cve) or {}).get("rank")
        if isinstance(old_rank, int) and isinstance(new_rank, int) and old_rank != new_rank:
            change["from_rank"] = old_rank
            change["to_rank"] = new_rank
    yield {"type": "decisions", "value": ranked}
    counts = Counter(str(d.get("decision") or "unknown") for d in ranked)
    yield from common.end_step(
        tr, entry,
        result=(f"رتبه‌بندی {len(ranked)} مورد انجام شد؛ "
                f"تأییدشده {counts.get('confirmed', 0)}، "
                f"نامشخص {counts.get('unknown', 0)}، "
                f"ردشده {counts.get('ruled_out', 0)}، "
                f"نامرتبط {counts.get('not_related', 0)}"),
        meta={"counts": dict(counts)},
        emit_state=False)
