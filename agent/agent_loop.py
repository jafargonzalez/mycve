"""حلقه ایجنت داده‌محور: انتخاب ابزار بعدی بر اساس وضعیت و پایان صریح.

پیاده‌سازی ابزارها در پکیج `tools/` است (هر ابزار یک ماژول جدا):
    baseline، extract_asset، kb_search، analyze_batch، add_cve، extract_version، investigate_conflicts،
    finalize، plan، synthesize، report، observe، finish

توالی معمول گام‌ها:

    baseline -> extract_asset -> kb_search -> analyze_batch(ها)
      -> investigate_conflicts(ها) -> finalize
      -> [plan: کوئری تکمیلی یا جمع‌بندی] -> synthesize -> report -> finish

در هر گام وضعیت فعلی (دارایی تشخیص‌داده‌شده، کاندیدهای بررسی‌نشده، تناقض‌های
بررسی‌نشده، نسبت موارد ردشده/نامشخص و ...) خوانده می‌شود و ابزار بعدی انتخاب
می‌شود. هر ابزار در رویداد `trace` (توالی کارها) و «کار جاری» در رویداد
`state` به UI منتقل می‌شود. وقتی همه CVEها بررسی شدند، ابزار finish رویداد
`state` با kind=done و ردیف پایانی «تمام شد ...» را منتشر می‌کند.
"""
from __future__ import annotations

import time
from typing import Generator

from . import analyzer, config, search, session
from tools import (add_cve, analyze_batch, baseline, extract_asset, extract_version,
                   finalize, finish, investigate_conflicts, kb_search, observe, plan,
                   policy, synthesize)
from tools.common import Trace

_MAX_STEPS = 200


# ------------------------------------------------------------- حلقه اصلی
def _agent_loop(state: dict, tr: Trace, *, user_message: str, round_no: int,
                synth_kind: str, observation: str = "",
                existing: session.AnalysisSession | None = None):
    """حلقه تصمیم‌محور: در هر گام از روی وضعیت، ابزار بعدی انتخاب می‌شود."""
    while not state.get("synthesized") and state["steps"] < _MAX_STEPS:
        state["steps"] += 1
        action = policy.decide_next(state)
        if action == "baseline":
            yield from baseline.run(state, tr, user_message)
            continue
        if action == "extract_asset":
            yield from extract_asset.run(state, tr, user_message)
            continue
        if action == "kb_search":
            query = str((state.get("asset") or {}).get("search_query") or "").strip()
            if not query:
                query = str((state.get("asset") or {}).get("product") or "") or user_message
            yield from kb_search.run(
                state, tr, query,
                reason="جستجوی اولیه بر اساس دارایی تشخیص‌داده‌شده", initial=True)
            state["search_done"] = True
            continue
        if action == "add_cve":
            yield from add_cve.run(state, tr)
            continue
        if action == "extract_version":
            yield from extract_version.run(state, tr)
            continue
        if action == "analyze_batch":
            batch = policy.unanalysed_hits(state)[:config.BATCH_SIZE]
            yield from analyze_batch.run(state, tr, batch, user_message)
            continue
        if action == "investigate_conflicts":
            cve_id = sorted(policy.pending_conflicts(state))[0]
            yield from investigate_conflicts.run(state, tr, cve_id)
            continue
        if action == "finalize":
            yield from finalize.run(state, tr)
            continue
        # action == "plan": داده‌محور تصمیم می‌گیریم کوئری تکمیلی بزنیم یا جمع‌بندی کنیم
        decision, reason, query = policy.decide_after_finalize(state, user_message)
        yield from plan.run(state, tr, decision, reason, query)
        if decision == "requery" and query:
            state["requery_attempts"] += 1
            yield from kb_search.run(
                state, tr, query,
                reason=(f"کوئری تکمیلی {state['requery_attempts']} از "
                        f"{state['max_requery']} — {reason}"),
                initial=False)
            state["finalized"] = False
            continue
        yield from synthesize.run(
            state, tr, user_message=user_message, observation=observation,
            existing=existing, round_no=round_no, synth_kind=synth_kind)
        return


def _fallback_finish(state: dict, tr: Trace, *, user_message: str,
                     round_no: int,
                     existing: session.AnalysisSession | None = None):
    """اگر به هر دلیلی حلقه زود تمام شد: امتیازدهی و ساخت پاسخ جایگزین."""
    if not state.get("finalized"):
        yield from finalize.run(state, tr)
    final_result = analyzer._normalize_final(
        {}, state.get("asset") or {}, state.get("decisions") or {})
    final_result["changes"] = analyzer._merge_changes(
        final_result.get("changes"), state.get("changes") or [])
    yield from finish.run(
        tr, state, final_result, user_message=user_message,
        round_no=round_no, existing=existing)


# --------------------------------------------------------------- دور اول (کامل)
def stream_initial(user_message: str,
                   session_id: str,
                   search_limit: int | None = None) -> Generator[dict, None, None]:
    """اجرای ایجنت برای پیام اول: تشخیص -> جستجو -> بررسی -> تناقض -> گزارش."""
    tr = Trace()
    yield {"type": "session", "value": session_id}
    state = policy.new_state(session_id, round_no=1)
    if search_limit:
        state["search_limit"] = int(search_limit)
    yield from _agent_loop(state, tr, user_message=user_message, round_no=1,
                           synth_kind="initial")
    if not state.get("synthesized"):
        yield from _fallback_finish(state, tr, user_message=user_message, round_no=1)


# ----------------------------------------------------- دورهای بعد (مشاهده جدید)
def stream_followup(existing: session.AnalysisSession,
                    observation: str) -> Generator[dict, None, None]:
    """دور بعد: دامنه بازبینی از روی مشاهده جدید انتخاب و CVEها بازبینی می‌شوند.

    اگر مشاهده‌ی جدید ورودی‌های تصمیم را عوض کند (نسخه/شاهد دارایی تغییر کند یا با
    مشاهده‌های قبلی تناقض داشته باشد) همه‌ی CVEها — حتی تأییدشده/ردشده — بازبینی
    می‌شوند، چون پیش‌نیازهایشان می‌تواند عوض شده باشد؛ در غیر این صورت دامنه مثل قبل
    CVEهای نامشخص/ذکرشده است.
    """
    tr = Trace()
    round_no = existing.round_no + 1

    yield {"type": "session", "value": existing.session_id}
    # اگر مشاهده جدید نسخه را از منبع معتبر تأیید کند، شاهد نسخه «قوی» می‌شود
    version_before = str((existing.asset or {}).get("version") or "").strip()
    sig_before = analyzer._asset_version_signature(existing.asset)
    observe.upgrade_asset_evidence(existing.asset, observation)
    version_after = str((existing.asset or {}).get("version") or "").strip()
    sig_after = analyzer._asset_version_signature(existing.asset)
    version_newly_known = not version_before and bool(version_after)
    asset_changed = sig_before != sig_after
    contradicted = observe.observation_conflicts_with_history(
        existing.history, observation)
    review_all = asset_changed or contradicted
    if asset_changed:
        # حکم نسخه‌ی منابع هر CVE برای نسخه‌ی قدیمی حساب شده بود؛ با نسخه‌ی جدید
        # از نو حساب می‌شود تا مقایسه‌ی قطعی جواب به‌روز بدهد.
        for hit in existing.hits:
            search.refresh_hit_versions(hit, existing.asset)
    review_reason = (
        "نسخه/شاهد نسخه‌ی دارایی تغییر کرد" if asset_changed else
        ("مشاهده‌ی جدید با مشاهده‌های قبلی تناقض دارد" if contradicted else ""))
    yield {"type": "asset", "value": existing.asset}

    decisions = existing.decisions
    hits_by_cve = {hit.cve_id.upper(): hit for hit in existing.hits}
    old_ranks = {cve_id: decision.get("rank")
                 for cve_id, decision in decisions.items()}
    scope, mentioned, unknown_ids = observe.select_scope(
        decisions, observation, review_all=review_all)

    yield {"type": "resume", "value": {
        "round": round_no,
        "total": len(decisions),
        "unknown": len(unknown_ids),
        "unchanged": len(decisions) - len(unknown_ids),
        "scope": len(scope),
        "review_all": review_all,
    }}

    state = policy.new_state(existing.session_id, round_no=round_no)
    state.update({
        "mode": "followup",
        "started_at": time.time(),
        "baseline_done": True,
        "baseline": existing.baseline or {},
        "asset": existing.asset,
        "observation": observation,
        "review_all": review_all,
        "review_reason": review_reason,
        "search_done": True,
        "hits": existing.hits,
        "hits_by_cve": hits_by_cve,
        "decisions": decisions,
        "max_requery": 0,
        "finalized": False,
        "old_ranks": old_ranks,
        "conflicts_reviewed": {
            cve_id for cve_id, decision in decisions.items()
            if str(decision.get("conflict_review") or "").strip()
        },
    })
    if version_newly_known:
        # تا نسخه معلوم نبود، جستجو نمی‌توانست نسخه‌محور باشد؛ حالا با کوئری نسخه‌دار
        # و کوئری‌های نوع آسیب‌پذیری دوباره جستجو می‌شود (کاندیداهای قبلی حفظ می‌شوند).
        state["search_done"] = False
        state["expansion_done"] = False
        state["force_expansion"] = True
        observe.refresh_search_query(existing.asset)

    # ابزار observe: انتخاب دامنه بازبینی و بازبینی CVEهای نامشخص با مدل
    yield from observe.run(
        state, tr, existing=existing, observation=observation,
        decisions=decisions, hits_by_cve=hits_by_cve, round_no=round_no,
        review_all=review_all, review_reason=review_reason)

    # ادامه با حلقه داده‌محور: تناقض‌ها -> امتیازدهی -> تصمیم -> جمع‌بندی
    yield from _agent_loop(state, tr, user_message=observation,
                           round_no=round_no, synth_kind="followup",
                           observation=observation, existing=existing)
    if not state.get("synthesized"):
        yield from _fallback_finish(state, tr, user_message=observation,
                                    round_no=round_no, existing=existing)
