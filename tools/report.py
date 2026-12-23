"""ابزار report: ساخت گزارش JSON مطابق قالب چالش و اعتبارسنجی آن."""
from __future__ import annotations

import time

from agent import analyzer
from agent import report as report_builder

from . import common


def run(tr: common.Trace, state: dict, final_result: dict, *, round_no: int):
    """ابزار ساخت گزارش JSON مطابق قالب و اعتبارسنجی (`challenge/report.schema.json`)."""
    entry = yield from common.begin_step(
        tr, "report", "ساخت گزارش JSON و اعتبارسنجی قالب",
        detail="مطابق challenge/report.schema.json",
        state_text="در حال ساخت گزارش نهایی…",
        call=(f"report.build_report(results={len(final_result.get('results') or [])}, "
              f"round={round_no})"))
    usage = {"tool_calls": int(state.get("model_calls") or 0),
             "seconds": round(time.time() - float(state.get("started_at") or time.time()), 2)}
    hit_dicts = [analyzer._hit_as_dict(hit) for hit in state.get("hits") or []]
    report_data = report_builder.build_report(
        state.get("asset") or {}, hit_dicts,
        final_result.get("results") or [], final_result,
        usage=usage, round_no=round_no)
    errors = report_builder.validate_report(report_data)
    final_result["report"] = report_data
    final_result["report_errors"] = errors
    yield from common.end_step(
        tr, entry,
        result=(f"گزارش ساخته شد: {len(report_data.get('findings') or [])} یافته، "
                f"{len(report_data.get('ruled_out') or [])} ردشده، "
                f"{len(report_data.get('contradictions') or [])} تناقض، "
                f"خطای قالب: {len(errors)}"),
        meta={"report_errors": len(errors)},
        emit_state=False)
