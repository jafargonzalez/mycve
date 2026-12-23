"""ابزار finish: اعلام پایان کار («تمام شد»)، ذخیره نشست و انتشار رویداد final."""
from __future__ import annotations

import uuid

from agent import session

from . import common
from . import report as report_tool


def done_summary(counts: dict, total: int, state: dict, round_no: int) -> str:
    """متن اعلام پایان کار ایجنت (همه CVEها بررسی شدند)."""
    parts = [
        f"تأییدشده: {counts.get('confirmed', 0)}",
        f"نامشخص: {counts.get('unknown', 0)}",
        f"ردشده: {counts.get('ruled_out', 0)}",
        f"نامرتبط: {counts.get('not_related', 0)}",
    ]
    text = f"تمام شد — بررسی {total} CVE کامل شد (" + "، ".join(parts) + ")"
    reviews = len(state.get("conflict_reviews") or [])
    if reviews:
        text += f"؛ تناقض منابع برای {reviews} مورد بررسی و ثبت شد"
    requery = int(state.get("requery_attempts") or 0)
    if requery:
        text += f"؛ {requery} کوئری تکمیلی برای یافتن کاندیدهای بیشتر زده شد"
    if round_no > 1:
        text += f" (دور {round_no})"
    return text


def run(tr: common.Trace, state: dict, final_result: dict, *,
        user_message: str, round_no: int,
        existing: session.AnalysisSession | None = None):
    """گزارش را می‌سازد، رویداد پایان («تمام شد») را منتشر و نشست را ذخیره می‌کند."""
    yield from report_tool.run(tr, state, final_result, round_no=round_no)

    counts = final_result.get("counts") or {}
    total = sum(int(value or 0) for value in counts.values())
    if not total:
        total = len(state.get("decisions") or {})
    summary_text = done_summary(counts, total, state, round_no)

    # ردیف پایانی توالی + رویداد «تمام شد»
    done_entry = tr.begin("finish", summary_text, kind="done",
                          state_text=summary_text,
                          call=f"done(total={total}, round={round_no})")
    tr.end(done_entry, result=summary_text, status="done",
           meta={"counts": counts, "round": round_no},
           state_text=summary_text)
    yield common.trace_event(done_entry)
    yield common.state_event(summary_text, kind="done", tool="finish",
                             progress={"done": total, "total": total},
                             tools=tr.tools_used)

    final_result["conflict_reviews"] = state.get("conflict_reviews") or []
    final_result["trace"] = [dict(item) for item in tr.entries]
    final_result["agent"] = {
        "done": True,
        "steps": tr.seq,
        "tools_used": list(tr.tools_used),
        "tools_used_labels": [common.TOOL_LABELS.get(tool, tool)
                              for tool in tr.tools_used],
        "summary": summary_text,
        "requery_attempts": int(state.get("requery_attempts") or 0),
        "conflict_reviews": len(state.get("conflict_reviews") or []),
        "round": round_no,
    }
    final_result["round"] = round_no

    # ذخیره نشست برای دورهای بعد
    if existing is not None:
        existing.asset = state.get("asset") or existing.asset
        existing.hits = state.get("hits") or existing.hits
        existing.decisions = state.get("decisions") or existing.decisions
        existing.round_no = round_no
        existing.last_answer = str(final_result.get("answer") or "")
        existing.history.append(user_message)
        session.save(existing)
    else:
        session.save(session.AnalysisSession(
            session_id=str(state.get("session_id") or uuid.uuid4().hex),
            asset=state.get("asset") or {},
            hits=state.get("hits") or [],
            decisions=state.get("decisions") or {},
            baseline=state.get("baseline") or {},
            round_no=round_no,
            last_answer=str(final_result.get("answer") or ""),
            history=[user_message],
        ))
    state["synthesized"] = True
    yield {"type": "final", "value": final_result}
