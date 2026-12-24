"""ابزار baseline: مقایسه قطعی نسخه (بدون مدل) برای تشخیص دارایی و رکوردهای پایگاه دانش."""
from __future__ import annotations

from agent import baseline as baseline_engine

from . import common


def run(state: dict, tr: common.Trace, user_message: str):
    """ابزار بیس‌لاین قطعی (بدون مدل) برای نمایش/گزارش کمکی."""
    yield {"type": "status", "value": "مقایسه قطعی نسخه..."}
    entry = yield from common.begin_step(
        tr, "baseline", "مقایسه قطعی نسخه (بدون مدل)",
        detail="تشخیص دارایی و مقایسه بازه‌ها از روی رکوردهای پایگاه دانش",
        state_text="در حال مقایسه قطعی نسخه…",
        call="baseline.run_baseline(user_message)")
    baseline_result = baseline_engine.run_baseline(
        user_message, limit=int(state.get("search_limit") or 0) or None)
    state["baseline"] = baseline_result
    state["baseline_done"] = True
    yield {"type": "baseline", "value": baseline_result}
    counts = baseline_result.get("counts") or {}
    detected = baseline_result.get("asset") or {}
    yield from common.end_step(
        tr, entry,
        result=(f"دارایی تشخیصی: {detected.get('product') or 'نامشخص'} "
                f"{detected.get('version') or ''} | "
                f"تأییدشده {counts.get('confirmed', 0)}، "
                f"نامشخص {counts.get('unknown', 0)}، "
                f"ردشده {counts.get('ruled_out', 0)}، "
                f"نامرتبط {counts.get('not_related', 0)}"),
        meta={"counts": counts},
        emit_state=False)
