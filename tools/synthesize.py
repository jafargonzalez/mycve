"""ابزار synthesize: جمع‌بندی نهایی پاسخ کاربر (پاسخ + تناقض‌ها + دلیل توقف) و پایان دور."""
from __future__ import annotations

from agent import analyzer, prompts, session

from . import common
from . import finish


def run(state: dict, tr: common.Trace, *, user_message: str,
        observation: str, existing: session.AnalysisSession | None,
        round_no: int, synth_kind: str):
    """ابزار جمع‌بندی نهایی (پاسخ کاربر + تناقض‌ها + دلیل توقف) و پایان دور."""
    entry = yield from common.begin_step(
        tr, "synthesize", "جمع‌بندی نهایی پاسخ",
        detail="پاسخ کاربر + تناقض‌ها + دلیل توقف",
        state_text="در حال جمع‌بندی پاسخ نهایی…",
        call=(f"llm.synthesize(round={round_no}, "
              f"decisions={len(state.get('decisions') or {})})"))
    yield {"type": "status", "value": "جمع‌بندی نهایی..."}
    if synth_kind == "followup" and existing is not None:
        scope_note = ("در این دور همه‌ی CVEها بازبینی شدند"
                      if state.get("review_all") else "")
        prompt = analyzer._build_followup_synthesis_prompt(
            existing, observation, state.get("changes") or [],
            scope_note=scope_note)
    else:
        prompt = analyzer._build_synthesis_prompt(
            user_message, state["asset"], state["decisions"],
            state["carry_summary"])
    state["model_calls"] += 1
    error = ""
    final_raw: dict = {}
    try:
        final_raw = yield from analyzer._run_json_stream(
            prompts.synthesis_prompt(), prompt, "جمع‌بندی نهایی")
    except Exception as exc:  # noqa: BLE001 - در صورت خطا خودمان پاسخ می‌سازیم
        error = str(exc)
    if not isinstance(final_raw, dict):
        final_raw = {}
    final_result = analyzer._normalize_final(
        final_raw, state["asset"], state["decisions"])
    final_result["changes"] = analyzer._merge_changes(
        final_result.get("changes"), state.get("changes") or [])
    if round_no >= 3:
        # پروتکل ارزیابی سه دور دارد؛ دور سوم آخرین دور است و پاسخ باید «نهایی» باشد
        final_result["status"] = "final"
        if not str(final_result.get("stop_reason") or "").strip():
            final_result["stop_reason"] = "تحلیل در سه دور کامل شد؛ تصمیم‌های باقی‌مانده با اطلاعات موجود ثبت شدند."
    if error:
        yield from common.end_step(
            tr, entry, status="error",
            result=f"خطای مدل ({error})؛ پاسخ جایگزین ساخته شد",
            meta={"error": error}, emit_state=False)
    else:
        yield from common.end_step(
            tr, entry,
            result=str(final_result.get("stop_reason") or "جمع‌بندی انجام شد")[:300],
            emit_state=False)
    yield from finish.run(
        tr, state, final_result, user_message=user_message,
        round_no=round_no, existing=existing)
