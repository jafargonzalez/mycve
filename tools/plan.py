"""ابزار plan: ثبت تصمیم داده‌محور «قدم بعدی» (کوئری تکمیلی یا جمع‌بندی)."""
from __future__ import annotations

from . import common


def run(state: dict, tr: common.Trace, decision: str, reason: str, query: str):
    """ابزار تصمیم‌گیری: نتیجه policy را در توالی کارها ثبت و قدم بعدی را اعلام می‌کند."""
    plan_entry = yield from common.begin_step(
        tr, "plan", "تصمیم‌گیری: قدم بعدی چیست؟",
        detail=reason, kind="think", state_text=reason,
        call=(f"policy.decide_after_finalize(decisions="
              f"{len(state.get('decisions') or {})}, "
              f"requery_used={int(state.get('requery_attempts') or 0)})"))
    yield from common.end_step(
        tr, plan_entry,
        result=(f"کوئری تکمیلی می‌زنم: {query}") if decision == "requery"
        else "همه موارد بررسی شد؛ می‌روم به جمع‌بندی نهایی",
        meta={"action": decision}, emit_state=False)
