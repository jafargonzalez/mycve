"""خط لوله اصلی: تحلیل اولیه -> جستجوی ۵۰ CVE -> بررسی دسته‌ای با LLM -> جمع‌بندی."""
from __future__ import annotations

import json
import re
import time
import uuid
from typing import Generator

from . import baseline, config, llm, prompts, query_builder, report, search, session, version_hint

# برچسب فارسی تصمیم هر CVE
DECISION_LABELS = {
    "confirmed": "تأیید شده",
    "ruled_out": "رد شده",
    "not_related": "نامرتبط",
    "unknown": "نامشخص",
    "pending": "در حال بررسی",
}

# مقادیر مجاز در خروجی مدل
_DECISIONS = {"confirmed", "ruled_out", "not_related", "unknown"}

# نگاشت مترادف‌های احتمالی مدل به چهار حالت مجاز (برای تصحیح بدون افتادن به unknown)
_DECISION_ALIASES = {
    "vulnerable": "confirmed",
    "affected": "confirmed",
    "true_positive": "confirmed",
    "likely": "confirmed",
    "potential": "confirmed",
    "not_vulnerable": "ruled_out",
    "not_affected": "ruled_out",
    "unaffected": "ruled_out",
    "rejected": "ruled_out",
    "false_positive": "ruled_out",
    "fixed": "ruled_out",
    "patched": "ruled_out",
    "irrelevant": "not_related",
    "unrelated": "not_related",
    "other_product": "not_related",
    "product_mismatch": "not_related",
    "suspicious": "unknown",
    "uncertain": "unknown",
    "inconclusive": "unknown",
}
_APPLICABILITY_LEVELS = {"high", "medium", "low", "unknown"}
_PRECONDITION_STATUSES = {"satisfied", "refuted", "unknown", "not_applicable"}
_RULED_OUT_KEYS = {"version_out_of_range", "distro_fixed", "vendor_patch_applied",
                   "precondition_refuted", "product_mismatch", "other"}

# ترتیب نمایش تصمیم‌ها در نتایج نهایی
_RESULT_ORDER = {"confirmed": 0, "unknown": 1, "ruled_out": 2, "not_related": 3}

# ---- لایه‌های امتیازدهی (طبق DESIGN.md) ----
# امتیاز = ۰٫۶۵ × احتمال صدق (applicability) + ۰٫۳۵ × (ریسک/۱۰)
APPLICABILITY_BASE = {
    "in_range": 0.55,     # نسخه در بازه است
    "unknown": 0.35,      # مقایسه/نسخه نامعلوم
    "no_range": 0.35,     # رکورد بازه‌ای برای محصول ندارد
    "no_version": 0.35,   # نسخه کاربر اعلام نشده
}
_UNKNOWN_GATE_CAP = 0.45     # سقف احتمال وقتی پیش‌نیاز نامشخص وجود دارد
_REFUTED_PENALTY = 0.90      # جریمه پیش‌نیاز ردشده
_SATISFIED_BONUS = 0.30      # پاداش وقتی همه پیش‌نیازها تأییدشده‌اند
_SEVERITY_RISK = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "none": 0.0}
_DEFAULT_RISK = 5.0
_KEV_BOOST = 0.7             # ریسک = CVSS + ۰٫۷ اگر KEV باشد (سقف ۱۰)
# آستانه برچسب احتمال صدق
_APPLICABILITY_THRESHOLDS = ((0.75, "high"), (0.45, "medium"), (0.15, "low"))

# دسته‌های پیش‌نیاز و مترادف‌های احتمالی خروجی مدل
_PRECONDITION_CATEGORIES = ("version", "module", "config", "endpoint", "access", "other")
_CATEGORY_ALIASES = {
    "version": "version", "نسخه": "version", "version_range": "version",
    "module": "module", "ماژول": "module", "component": "module",
    "config": "config", "configuration": "config", "پیکربندی": "config",
    "endpoint": "endpoint", "اندپوینت": "endpoint", "exposure": "endpoint",
    "access": "access", "دسترسی": "access", "privilege": "access",
}


def stream_analysis(user_message: str,
                    session_id: str | None = None) -> Generator[dict, None, None]:
    """انتخاب مسیر تحلیل: دور اول (جستجو و تحلیل کامل) یا دور بعدی (فقط بازبینی نامشخص‌ها)."""
    existing = session.get(session_id)
    if existing is not None:
        yield from _stream_followup(existing, user_message)
        return
    yield from _stream_initial(user_message, session_id or uuid.uuid4().hex)


def _stream_initial(user_message: str, session_id: str) -> Generator[dict, None, None]:
    """دور اول: بیس‌لاین قطعی -> تحلیل اولیه -> جستجوی CVEها -> بررسی دسته‌ای -> جمع‌بندی."""
    started_at = time.time()
    model_calls = 0
    yield {"type": "session", "value": session_id}

    # ۰) بیس‌لاین قطعی (بدون LLM): فقط برای گزارش/نمایش؛ به تصمیم مدل تحمیل نمی‌شود
    yield {"type": "status", "value": "مقایسه قطعی نسخه..."}
    baseline_result = baseline.run_baseline(user_message)
    yield {"type": "baseline", "value": baseline_result}

    # ۱) تحلیل اولیه: تشخیص محصول/نسخه و ساخت کوئری انگلیسی جستجو
    yield {"type": "status", "value": "تحلیل اولیه ورودی..."}
    model_calls += 1
    try:
        asset_raw = yield from _run_json_stream(
            prompts.extraction_prompt(), user_message, "تحلیل اولیه ورودی", 4000)
    except Exception:  # noqa: BLE001 - در صورت خطای مدل با متن خام ادامه می‌دهیم
        asset_raw = {}
    asset = query_builder.normalize_asset(asset_raw, user_message)
    yield {"type": "asset", "value": asset}

    # ۲) جستجوی هیبریدی: رکوردهای CVE برتر (یکتا بر اساس شناسه)
    yield {"type": "status", "value": "جستجوی هیبریدی در پایگاه دانش..."}
    hits = _unique_hits(search.search_cves(asset["search_query"], asset=asset))
    yield {"type": "hits", "value": [_hit_as_dict(hit) for hit in hits]}

    # ۳) بررسی دسته‌ای: هر بار چند CVE همراه با خلاصه تصمیمات قبلی
    decisions: dict[str, dict] = {}
    carry_summary = ""
    batches = [hits[i:i + config.BATCH_SIZE] for i in range(0, len(hits), config.BATCH_SIZE)]

    for batch_index, batch in enumerate(batches, start=1):
        step_title = f"بررسی دسته {batch_index} از {len(batches)} ({len(batch)} مورد)"
        batch_prompt = _build_batch_prompt(
            user_message, asset, batch, decisions, carry_summary)
        batch_result: dict = {}
        model_calls += 1
        try:
            batch_result = yield from _run_json_stream(
                prompts.batch_check_prompt(), batch_prompt, step_title)
            batch_decisions = _normalize_decisions(batch_result.get("decisions"), batch, asset)
        except Exception as exc:  # noqa: BLE001 - خطای یک دسته، کل تحلیل را متوقف نکند
            yield {"type": "notice", "value": f"خطا در {step_title}: {exc}"}
            batch_decisions = _normalize_decisions([], batch, asset)
        for decision in batch_decisions:
            decisions[decision["cve_id"]] = decision
        yield {"type": "decisions", "value": batch_decisions}

        summary_text = str(batch_result.get("summary") or "").strip()
        if summary_text:
            carry_summary = summary_text

    # ۳.۵) امتیازدهی/رتبه‌بندی همه CVEها و ادغام بررسی‌های مشترک (یک‌جا، از روی همه)
    hits_by_cve = {hit.cve_id.upper(): hit for hit in hits}
    ranked_decisions = _finalize_decisions(decisions, hits_by_cve, asset)
    yield {"type": "decisions", "value": ranked_decisions}

    # ۴) جمع‌بندی نهایی: پاسخ کاربر، تناقض‌ها، تغییرات، دلیل توقف
    yield {"type": "status", "value": "جمع‌بندی نهایی..."}
    synthesis_prompt = _build_synthesis_prompt(user_message, asset, decisions, carry_summary)
    model_calls += 1
    try:
        final_raw = yield from _run_json_stream(
            prompts.synthesis_prompt(), synthesis_prompt, "جمع‌بندی نهایی")
    except Exception:  # noqa: BLE001 - اگر جمع‌بندی ناموفق بود، خودمان پاسخ می‌سازیم
        final_raw = {}
    final_result = _normalize_final(final_raw, asset, decisions)
    final_result["round"] = 1

    # ۵) ساخت گزارش مطابق قالب challenge/report.schema.json
    usage = {"tool_calls": model_calls, "seconds": time.time() - started_at}
    hit_dicts = [_hit_as_dict(hit) for hit in hits]
    report_data = report.build_report(
        asset, hit_dicts, final_result["results"], final_result, usage=usage, round_no=1)
    final_result["report"] = report_data
    final_result["report_errors"] = report.validate_report(report_data)

    # ذخیره نشست برای دورهای بعد
    session.save(session.AnalysisSession(
        session_id=session_id,
        asset=asset,
        hits=hits,
        decisions=decisions,
        baseline=baseline_result,
        round_no=1,
        last_answer=final_result["answer"],
        history=[user_message],
    ))
    yield {"type": "final", "value": final_result}


def _stream_followup(existing: session.AnalysisSession,
                     observation: str) -> Generator[dict, None, None]:
    """دورهای بعد: جستجو انجام نمی‌شود؛ فقط CVEهای «نامشخص» با مشاهده جدید بازبینی می‌شوند."""
    started_at = time.time()
    model_calls = 0
    round_no = existing.round_no + 1

    yield {"type": "session", "value": existing.session_id}
    yield {"type": "asset", "value": existing.asset}

    unknown_ids = [
        cve_id for cve_id, decision in existing.decisions.items()
        if str(decision.get("decision") or "") == "unknown"
    ]
    yield {"type": "resume", "value": {
        "round": round_no,
        "total": len(existing.decisions),
        "unknown": len(unknown_ids),
        "unchanged": len(existing.decisions) - len(unknown_ids),
    }}

    hits_by_cve = {hit.cve_id.upper(): hit for hit in existing.hits}
    old_ranks = {cve_id: decision.get("rank")
                 for cve_id, decision in existing.decisions.items()}
    changes: list[dict] = []

    if not unknown_ids:
        yield {"type": "status", "value":
               "همه CVEها قبلاً تعیین وضعیت شده‌اند؛ موردی برای بازبینی نیست."}
    else:
        yield {"type": "status", "value":
               f"دور {round_no}: بازبینی {len(unknown_ids)} مورد نامشخص..."}
        batches = [unknown_ids[i:i + config.BATCH_SIZE]
                   for i in range(0, len(unknown_ids), config.BATCH_SIZE)]
        for batch_index, batch_ids in enumerate(batches, start=1):
            step_title = f"بازبینی دسته {batch_index} از {len(batches)} ({len(batch_ids)} نامشخص)"
            batch_hits = [hits_by_cve[cve_id] for cve_id in batch_ids if cve_id in hits_by_cve]
            prompt = _build_followup_prompt(
                existing, observation, batch_ids, hits_by_cve)
            model_calls += 1
            try:
                result_raw = yield from _run_json_stream(
                    prompts.followup_evidence_prompt(), prompt, step_title)
                normalized = _normalize_decisions(
                    result_raw.get("decisions"), batch_hits, existing.asset)
            except Exception as exc:  # noqa: BLE001 - خطای یک دسته، تحلیل را متوقف نکند
                yield {"type": "notice", "value": f"خطا در {step_title}: {exc}"}
                normalized = []

            batch_updated = []
            for decision in normalized:
                cve_id = decision["cve_id"]
                if cve_id not in unknown_ids:
                    continue
                previous = existing.decisions.get(cve_id) or {}
                if previous.get("decision") != decision["decision"]:
                    changes.append({
                        "cve": cve_id,
                        "reason": decision.get("reason") or "بر اساس مشاهده جدید",
                    })
                existing.decisions[cve_id] = decision
                batch_updated.append(decision)
            if batch_updated:
                yield {"type": "decisions", "value": batch_updated}

    # به‌روزرسانی امتیاز/احتمال/رتبه همه CVEها بر اساس شواهد دور جدید
    ranked_decisions = _finalize_decisions(existing.decisions, hits_by_cve, existing.asset)
    for change in changes:
        cve_key = str(change.get("cve") or "").upper()
        old_rank = old_ranks.get(cve_key)
        new_rank = (existing.decisions.get(cve_key) or {}).get("rank")
        if isinstance(old_rank, int) and isinstance(new_rank, int) and old_rank != new_rank:
            change["from_rank"] = old_rank
            change["to_rank"] = new_rank
    if ranked_decisions:
        yield {"type": "decisions", "value": ranked_decisions}

    # جمع‌بندی نهایی این دور
    yield {"type": "status", "value": "جمع‌بندی نهایی..."}
    synthesis_text = _build_followup_synthesis_prompt(existing, observation, changes)
    model_calls += 1
    try:
        final_raw = yield from _run_json_stream(
            prompts.synthesis_prompt(), synthesis_text, "جمع‌بندی نهایی")
    except Exception:  # noqa: BLE001 - اگر جمع‌بندی ناموفق بود، خودمان پاسخ می‌سازیم
        final_raw = {}
    final_result = _normalize_final(final_raw, existing.asset, existing.decisions)
    final_result["changes"] = _merge_changes(final_result.get("changes"), changes)
    final_result["round"] = round_no

    existing.round_no = round_no
    existing.last_answer = final_result["answer"]
    existing.history.append(observation)

    usage = {"tool_calls": model_calls, "seconds": time.time() - started_at}
    hit_dicts = [_hit_as_dict(hit) for hit in existing.hits]
    report_data = report.build_report(
        existing.asset, hit_dicts, final_result["results"], final_result,
        usage=usage, round_no=round_no)
    final_result["report"] = report_data
    final_result["report_errors"] = report.validate_report(report_data)

    session.save(existing)
    yield {"type": "final", "value": final_result}


def analyze_user_message(user_message: str, session_id: str | None = None) -> dict:
    """نسخه بدون استریم: همه رویدادها را اجرا و خروجی نهایی را برمی‌گرداند."""
    asset: dict = {}
    hits: list[dict] = []
    final: dict = {}
    baseline_result: dict = {}
    resolved_session = session_id or ""
    resume_info: dict = {}
    for event in stream_analysis(user_message, session_id):
        if event["type"] == "session":
            resolved_session = event["value"]
        elif event["type"] == "resume":
            resume_info = event["value"]
        elif event["type"] == "asset":
            asset = event["value"]
        elif event["type"] == "hits":
            hits = event["value"]
        elif event["type"] == "baseline":
            baseline_result = event["value"]
        elif event["type"] == "final":
            final = event["value"]
    return {"user_message": user_message, "session_id": resolved_session,
            "resume": resume_info, "asset": asset, "hits": hits,
            "baseline": baseline_result, **final}


def _run_json_stream(system_prompt: str, user_prompt: str, step_title: str,
                     max_tokens: int = config.STREAM_MAX_TOKENS) -> Generator[dict, None, dict]:
    """اجرای یک کال استریم با خروجی JSON؛ رویدادها را yield و نتیجه را return می‌کند."""
    yield {"type": "step", "value": step_title}
    parsed: dict | None = None
    for event in llm.stream_llm_json(system_prompt, user_prompt,
                                     max_attempts=2, max_tokens=max_tokens):
        if event["type"] == "json":
            parsed = event["value"]
        else:
            yield event
    return parsed if isinstance(parsed, dict) else {}


def _unique_hits(hits: list[search.CveHit]) -> list[search.CveHit]:
    """حذف رکوردهای تکراری بر اساس شناسه CVE (اولین رکورد نگه داشته می‌شود)."""
    seen: set[str] = set()
    unique: list[search.CveHit] = []
    for hit in hits:
        if not hit.cve_id or hit.cve_id in seen:
            continue
        seen.add(hit.cve_id)
        unique.append(hit)
    return unique


def _build_batch_prompt(user_message: str, asset: dict, batch: list[search.CveHit],
                        decisions: dict[str, dict], carry_summary: str) -> str:
    """ساخت ورودی مدل برای بررسی یک دسته CVE (با نشانه مقایسه قطعی نسخه)."""
    lines = [
        "پیام کاربر:",
        user_message,
        "",
        "تحلیل اولیه دارایی:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'}",
        f"- توزیع: {asset.get('distro') or 'نامشخص'}",
        f"- اطمینان تشخیص: {asset.get('confidence')}",
        f"- CVEهای ذکرشده کاربر: {', '.join(asset.get('cve_ids') or []) or 'ندارد'}",
        "",
        "خلاصه و پلن مدل از دسته‌های قبلی:",
        carry_summary or "این اولین دسته است.",
        "",
        "تصمیمات ثبت‌شده تا اینجا:",
        _format_decisions_digest(decisions),
        "",
        "دسته فعلی برای بررسی:",
    ]
    for index, hit in enumerate(batch, start=1):
        lines.append(_format_hit_for_model(index, hit, asset))
    return "\n".join(lines)


def _format_decisions_digest(decisions: dict[str, dict]) -> str:
    """خلاصه متنی تصمیمات قبلی برای دادن به مدل در قدم بعد."""
    if not decisions:
        return "(هنوز تصمیمی ثبت نشده است)"
    lines = []
    for cve_id, decision in decisions.items():
        reason = str(decision.get("reason") or "")[:160]
        lines.append(f"- {cve_id}: {decision.get('decision')} | {reason}")
    return "\n".join(lines)


def _range_brief(item: dict, include_source: bool = True) -> str:
    """نمایش فشرده یک بازه نسخه برای پرامپت مدل."""
    if not isinstance(item, dict):
        return ""
    if item.get("match_all"):
        text = "همه نسخه‌ها"
    else:
        parts = []
        if item.get("version") is not None:
            parts.append(f"= {item.get('version')}")
        if item.get("version_start") is not None:
            op = ">=" if item.get("version_start_inclusive", True) else ">"
            parts.append(f"{op}{item.get('version_start')}")
        if item.get("version_end") is not None:
            op = "<=" if item.get("version_end_inclusive", True) else "<"
            parts.append(f"{op}{item.get('version_end')}")
        text = " ".join(parts) or "?"
    extra = []
    if item.get("platform"):
        extra.append(f"platform={item.get('platform')}")
    if item.get("package"):
        extra.append(f"package={item.get('package')}")
    if item.get("cpe_product"):
        extra.append(f"cpe_product={item.get('cpe_product')}")
    status = str(item.get("status") or "")
    if status and status != "affected":
        extra.append(status)
    if item.get("confidence"):
        extra.append(f"confidence={item.get('confidence')}")
    if extra:
        text += " (" + "، ".join(extra) + ")"
    if include_source and str(item.get("source") or "").strip():
        text += f" [{item.get('source')}]"
    return text


def _ranges_brief(ranges: list[dict], limit: int = 40,
                  include_source: bool = True) -> str:
    """فهرست فشرده بازه‌ها برای پرامپت (با سقف امن برای کنترل حجم)."""
    items = [text for text in (
        _range_brief(item, include_source=include_source) for item in (ranges or [])) if text]
    if not items:
        return "(ندارد)"
    if len(items) > limit:
        return "؛ ".join(items[:limit]) + f"؛ ... (+{len(items) - limit} مورد دیگر)"
    return "؛ ".join(items)


def _normalize_text(text: str) -> str:
    """یکسان‌سازی متن برای مقایسه توضیحات منابع."""
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def _format_source_for_model(entry: dict, merged_description: str) -> str:
    """نمایش اطلاعات کامل یک منبع برای پرامپت (CVSS/شدت/بازه‌ها/توضیح متفاوت)."""
    name = str(entry.get("source") or "knowledge_base")
    parts = [f"منبع: {name}"]
    if entry.get("basis"):
        parts.append("منبع مبنا")
    if entry.get("type"):
        parts.append(f"نوع={entry.get('type')}")
    if entry.get("cvss_score") is not None:
        parts.append(f"CVSS={entry.get('cvss_score')}")
    if entry.get("severity"):
        parts.append(f"شدت={entry.get('severity')}")
    if entry.get("kev"):
        kev_date = entry.get("kev_date_added")
        parts.append("KEV=بله" + (f" ({kev_date})" if kev_date else ""))
    if entry.get("cwe"):
        parts.append("CWE=" + "، ".join(entry.get("cwe") or []))
    if entry.get("url"):
        parts.append(f"لینک={entry.get('url')}")
    lines = ["  - " + " | ".join(parts)]
    ranges = entry.get("affected_ranges") or []
    if ranges:
        lines.append("    بازه‌های آسیب‌پذیر این منبع: "
                     + _ranges_brief(ranges, limit=30, include_source=False))
    if entry.get("unaffected_ranges"):
        lines.append("    بازه‌های غیرآسیب‌پذیر این منبع: "
                     + _ranges_brief(entry.get("unaffected_ranges") or [], limit=12,
                                     include_source=False))
    if entry.get("fixed"):
        lines.append("    وصله‌های این منبع: "
                     + _ranges_brief(entry.get("fixed") or [], limit=12,
                                     include_source=False))
    description = str(entry.get("description") or "").strip()
    if description and _normalize_text(description) != _normalize_text(merged_description):
        lines.append("    توضیح متفاوت این منبع: " + description[:500])
    return "\n".join(lines)


def _format_conflicts_for_model(conflicts: list[dict]) -> str:
    """نمایش تناقض‌های قطعی بین منابع برای پرامپت مدل."""
    if not conflicts:
        return ""
    lines = ["\nتناقض‌های قطعی منابع:"]
    for item in conflicts:
        between = "، ".join(str(name) for name in (item.get("between") or []))
        lines.append(
            f"  - {item.get('about')} | بین: {between} | {item.get('explanation')}")
    return "\n".join(lines)


def _format_hit_for_model(index: int, hit: search.CveHit, asset: dict) -> str:
    """نمایش یک رکورد CVE برای مدل: اطلاعات هر منبع، منبع مبنا و تناقض‌ها."""
    version = asset.get("version")
    comparison = version_hint.compare(asset, _hit_for_compare(hit))
    hint_line = f"{comparison.verdict} — {comparison.detail}"
    if comparison.fixed_version:
        hint_line += f" (نسخه وصله: {comparison.fixed_version})"
    sources = hit.sources or (
        [{"source": hit.source_name, "url": hit.source_url, "basis": True}]
        if hit.source_name or hit.source_url else [])
    basis_name = hit.basis_source or (str(sources[0].get("source") or "") if sources else "") or "نامشخص"
    source_lines = "\n".join(
        _format_source_for_model(entry, hit.description) for entry in sources)
    cwe_text = "، ".join(hit.cwe) if getattr(hit, "cwe", None) else "نامشخص"
    return (
        f"\n[{index}] {hit.cve_id} | {hit.title}\n"
        f"توضیح (کامل‌ترین منبع؛ منبع مبنا برای تحلیل: {basis_name}): {hit.description}\n"
        f"مقدارهای مبنا: شدت={hit.severity or 'نامشخص'} | CVSS={hit.cvss_score} | "
        f"KEV(اگر هر منبعی)={hit.kev} | CWE={cwe_text}\n"
        f"نشانه مقایسه قطعی نسخه: {hint_line} (نسخه کاربر: {version or 'نامشخص'})\n"
        f"بازه‌های آسیب‌پذیر ادغام‌شده: {_ranges_brief(hit.affected_ranges)}\n"
        f"بازه‌های غیرآسیب‌پذیر ادغام‌شده: {_ranges_brief(hit.unaffected_ranges)}\n"
        f"نسخه‌های وصله‌شده ادغام‌شده: {_ranges_brief(hit.fixed)}\n"
        f"منبع مبنا: {basis_name} (در تناقض‌ها مبنای تحلیل است؛ استثنا: KEV از cisa_kev "
        f"و وضعیت وصله توزیع از ubuntu_tracker)\n"
        f"منابع ({len(sources)}) — اطلاعات هر منبع جدا آمده:\n{source_lines}"
        f"{_format_conflicts_for_model(hit.source_conflicts or [])}"
    )


def _build_followup_prompt(existing: session.AnalysisSession, observation: str,
                           cve_ids: list[str],
                           hits_by_cve: dict[str, search.CveHit]) -> str:
    """ساخت ورودی مدل برای بازبینی CVEهای نامشخص با مشاهده جدید."""
    asset = existing.asset
    first_message = existing.history[0] if existing.history else ""
    lines = [
        "پیام اولیه کاربر:",
        first_message,
        "",
        "تحلیل اولیه دارایی:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'}",
        f"- توزیع: {asset.get('distro') or 'نامشخص'}",
        f"- اطمینان تشخیص: {asset.get('confidence')}",
        "",
        "مشاهده/نتیجه بررسی جدید کاربر (دور فعلی):",
        observation,
        "",
        "وضعیت فعلی CVEهای نامشخص که فقط این‌ها باید بازبینی شوند:",
    ]
    for index, cve_id in enumerate(cve_ids, start=1):
        decision = existing.decisions.get(cve_id) or {}
        preconditions = "; ".join(
            f"{item.get('text')} [{item.get('status')}]"
            for item in decision.get("preconditions", [])
        ) or "ندارد"
        lines.append(
            f"\n--- {cve_id} ---\n"
            f"تصمیم فعلی: unknown | دلیل قبلی: {decision.get('reason') or 'ندارد'} | "
            f"پیش‌نیازهای قبلی: {preconditions}"
        )
        hit = hits_by_cve.get(cve_id)
        if hit:
            lines.append(_format_hit_for_model(index, hit, asset))
    return "\n".join(lines)


def _build_followup_synthesis_prompt(existing: session.AnalysisSession, observation: str,
                                     changes: list[dict]) -> str:
    """ساخت ورودی مدل برای جمع‌بندی دور بعد از بازبینی نامشخص‌ها."""
    asset = existing.asset
    first_message = existing.history[0] if existing.history else ""
    lines = [
        "پیام اولیه کاربر:",
        first_message,
        "",
        "دارایی:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'}",
        f"- توزیع: {asset.get('distro') or 'نامشخص'}",
        "",
        "مشاهده/نتیجه بررسی جدید کاربر (دور فعلی):",
        observation,
        "",
        "پاسخ دور قبل:",
        existing.last_answer or "(ندارد)",
        "",
        "تغییرات این دور (تصمیم قبلی -> تصمیم جدید):",
        _format_changes(changes),
        "",
        "راهنمای منابع: هر CVE یک «منبع مبنا» دارد و تناقض‌های منابع در فهرست تصمیمات آمده است؛ "
        "در پاسخ نهایی تناقض‌ها را ذکر کن و بگو کدام منبع مبنا قرار گرفته است.",
        "",
        "تصمیمات نهایی همه CVEها:",
        _format_full_decisions(existing.decisions),
        "",
        "توجه: فقط CVEهای نامشخص قبلی بازبینی شدند؛ سایر موارد "
        "(تأییدشده / ردشده / نامرتبط) بدون تغییر ماندند.",
    ]
    return "\n".join(lines)


def _format_changes(changes: list[dict]) -> str:
    """نمایش متنی تغییرات تصمیم‌ها برای پرامپت جمع‌بندی."""
    if not changes:
        return "(تغییری ثبت نشده است)"
    return "\n".join(f"- {item.get('cve')}: {item.get('reason')}" for item in changes)


def _merge_changes(model_changes, computed_changes) -> list[dict]:
    """ادغام تغییرات گزارش‌شده مدل با تغییرات محاسبه‌شده کد (بدون تکرار)."""
    merged: list[dict] = []
    seen: set[str] = set()
    for entry in list(model_changes or []) + list(computed_changes or []):
        if not isinstance(entry, dict):
            continue
        cve = str(entry.get("cve") or "").strip()
        if not cve or cve in seen:
            continue
        seen.add(cve)
        merged.append({"cve": cve, "reason": str(entry.get("reason") or "").strip()})
    return merged


def _build_synthesis_prompt(user_message: str, asset: dict,
                            decisions: dict[str, dict], carry_summary: str) -> str:
    """ساخت ورودی مدل برای جمع‌بندی نهایی."""
    lines = [
        "پیام کاربر:",
        user_message,
        "",
        "تحلیل اولیه دارایی:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'}",
        f"- توزیع: {asset.get('distro') or 'نامشخص'}",
        f"- اطمینان تشخیص: {asset.get('confidence')}",
        "",
        "خلاصه پلن و جمع‌بندی مدل:",
        carry_summary or "(ندارد)",
        "",
        "راهنمای منابع: هر CVE یک «منبع مبنا» دارد و تناقض‌های منابع در فهرست تصمیمات آمده است؛ "
        "در پاسخ نهایی تناقض‌ها را ذکر کن و بگو کدام منبع مبنا قرار گرفته و چه اطلاعاتی را مبنا قرار داده‌ای.",
        "",
        "تصمیمات نهایی همه CVEها:",
        _format_full_decisions(decisions),
    ]
    return "\n".join(lines)


def _format_full_decisions(decisions: dict[str, dict]) -> str:
    """نمایش کامل تصمیمات و پیش‌نیازها برای جمع‌بندی نهایی."""
    if not decisions:
        return "(CVEای بررسی نشد)"
    lines = []
    for cve_id, decision in decisions.items():
        preconditions = "; ".join(
            f"{item['text']} [{item['status']}]" for item in decision.get("preconditions", [])
        )
        checks = "; ".join(
            str(item.get("action") or "") for item in decision.get("checks", [])
        )
        conflicts = decision.get("conflicts") or []
        conflict_text = ""
        if conflicts:
            conflict_text = " | تناقض منابع: " + "؛ ".join(
                f"{item.get('about')} بین {'/'.join(item.get('between') or [])}: "
                f"{item.get('explanation')}"
                for item in conflicts[:3])
        lines.append(
            f"- {cve_id}: {decision.get('decision')} | رتبه: {decision.get('rank')}"
            f" | منبع مبنا: {decision.get('basis_source') or 'نامشخص'}"
            f" | احتمال صدق: {decision.get('applicability')} ({decision.get('applicability_score')})"
            f" | امتیاز: {decision.get('score')} | ریسک: {decision.get('risk_score')}"
            f" | اثر: {decision.get('impact')}"
            f" | دلیل: {decision.get('reason')}"
            f" | پیش‌نیازها: {preconditions or 'ندارد'}"
            f" | بررسی‌های پیشنهادی: {checks or 'ندارد'}"
            f"{conflict_text}"
        )
    return "\n".join(lines)


def _normalize_decisions(raw_decisions, batch: list[search.CveHit],
                         asset: dict) -> list[dict]:
    """یکسان‌سازی تصمیم‌های یک دسته و اعمال مقایسه قطعی نسخه."""
    by_id: dict[str, dict] = {}
    if isinstance(raw_decisions, list):
        for item in raw_decisions:
            if isinstance(item, dict):
                by_id[str(item.get("cve_id") or "").upper()] = item
    normalized = []
    for hit in batch:
        decision = _normalize_decision(by_id.get(hit.cve_id.upper()) or {}, hit.cve_id)
        decision = _apply_version_hint(decision, hit, asset)
        decision["basis_source"] = hit.basis_source
        decision["conflicts"] = _merge_conflicts(
            decision.get("conflicts"), getattr(hit, "source_conflicts", []) or [])
        normalized.append(decision)
    return normalized


def _apply_version_hint(decision: dict, hit: search.CveHit, asset: dict) -> dict:
    """اعمال نتیجه مقایسه قطعی نسخه (upstream + بک‌پورت توزیع) روی تصمیم مدل.

    قاعده اجباری: نسخه خارج از بازه یا وصله‌شده توسط توزیع همیشه «رد شده» است،
    حتی اگر مدل تصمیم دیگری گرفته باشد (مدل فقط می‌تواند حالت‌های دیگر را تصحیح کند).
    پیش‌نیاز «نسخه» هم به‌صورت قطعی از همین مقایسه پر/به‌روز می‌شود.
    """
    comparison = version_hint.compare(asset, _hit_for_compare(hit))
    decision["version_hint"] = comparison.verdict
    decision["version_hint_detail"] = comparison.detail
    _apply_version_precondition(decision, comparison, asset)
    if decision["decision"] == "ruled_out":
        return decision
    if comparison.verdict == "out_of_range":
        decision["decision"] = "ruled_out"
        decision["decision_label"] = DECISION_LABELS["ruled_out"]
        decision["reason"] = (
            f"نسخه {asset.get('version')} خارج از بازه آسیب‌پذیر این CVE است "
            f"({comparison.detail}) — مقایسه قطعی نسخه."
        )
        decision["ruled_out_reason_key"] = "version_out_of_range"
    elif comparison.verdict == "distro_fixed":
        decision["decision"] = "ruled_out"
        decision["decision_label"] = DECISION_LABELS["ruled_out"]
        decision["reason"] = comparison.detail
        decision["ruled_out_reason_key"] = "distro_fixed"
    return decision


def _apply_version_precondition(decision: dict, comparison,
                                asset: dict) -> None:
    """اطمینان از وجود پیش‌نیاز «نسخه» با وضعیت قطعی از مقایسه نسخه.

    وضعیت: in_range=>satisfied | out_of_range/distro_fixed=>refuted | بقیه=>unknown
    اگر مدل قبلاً پیش‌نیاز نسخه ساخته باشد، وضعیت آن با نتیجه قطعی هم‌راستا می‌شود.
    """
    preconditions = decision.setdefault("preconditions", [])
    version = str((asset or {}).get("version") or "").strip() or "نامشخص"
    verdict = comparison.verdict
    if verdict == "in_range":
        status = "satisfied"
        text = f"نسخه کاربر ({version}) در بازه آسیب‌پذیر این CVE باشد"
    elif verdict in {"out_of_range", "distro_fixed"}:
        status = "refuted"
        text = f"نسخه کاربر ({version}) در بازه آسیب‌پذیر این CVE باشد"
    else:
        status = "unknown"
        text = (f"نسخه کاربر ({version}) در بازه آسیب‌پذیر این CVE باشد "
                f"(برای این محصول بازه/نسخه قطعی نیست)")
    evidence = [f"version_hint:{verdict}"]
    if comparison.detail:
        evidence.append(comparison.detail)

    existing = next(
        (item for item in preconditions if item.get("category") == "version"), None)
    if existing is not None:
        existing["status"] = status
        existing["evidence"] = evidence
        if not str(existing.get("text") or "").strip():
            existing["text"] = text
        return
    preconditions.insert(0, {
        "text": text,
        "category": "version",
        "status": status,
        "evidence": evidence,
    })


def _hit_for_compare(hit: search.CveHit) -> dict:
    """تبدیل CveHit به دیکشنری مورد نیاز مقایسه قطعی نسخه."""
    return {
        "product_key": hit.product_key,
        "affected_ranges": hit.affected_ranges,
        "unaffected_ranges": hit.unaffected_ranges,
        "fixed": hit.fixed,
    }


# --------------------------------------------------------- امتیاز، رتبه و بررسی مشترک
def _finalize_decisions(decisions: dict[str, dict],
                        hits_by_cve: dict[str, search.CveHit],
                        asset: dict) -> list[dict]:
    """محاسبه احتمال صدق/اثر/ریسک/امتیاز/رتبه و بررسی‌های مشترک (هر دور از نو)."""
    for cve_id, decision in decisions.items():
        hit = hits_by_cve.get(cve_id.upper())
        _apply_precondition_rules(decision)
        _score_decision(decision, hit)
    _merge_shared_checks(decisions)
    ordered = sorted(decisions.values(), key=_rank_key)
    for index, decision in enumerate(ordered, start=1):
        decision["rank"] = index
    return ordered


def _rank_key(decision: dict):
    """کلید رتبه‌بندی: یافته‌ها (تأیید/نامشخص) بر اساس امتیاز، سپس بقیه."""
    bucket = 0 if decision.get("decision") in {"confirmed", "unknown"} else 1
    return (
        bucket,
        -float(decision.get("score") or 0.0),
        -float(decision.get("risk_score") or 0.0),
        str(decision.get("cve_id") or ""),
    )


def _apply_precondition_rules(decision: dict) -> None:
    """منطق قطعی پیش‌نیازها روی تصمیم CVE:

    ۱) اگر حتی یک پیش‌نیاز مرتبط «ردشده» باشد، کل CVE «رد شده» است.
    ۲) «تأیید شده» فقط وقتی مجاز است که همه پیش‌نیازهای مرتبط «تأییدشده» باشند؛
       اگر حتی یک پیش‌نیاز هنوز نامشخص باشد، تصمیم در حالت «نامشخص» می‌ماند.
    پیش‌نیازهای not_applicable مانع تأیید نیستند (بی‌ربط به هدف‌اند).
    """
    if decision.get("decision") in {"ruled_out", "not_related"}:
        return

    relevant = [item for item in decision.get("preconditions", [])
                if item.get("status") != "not_applicable"]
    refuted = [item for item in relevant if item.get("status") == "refuted"]
    if refuted:
        decision["decision"] = "ruled_out"
        decision["decision_label"] = DECISION_LABELS["ruled_out"]
        decision["ruled_out_reason_key"] = "precondition_refuted"
        texts = "؛ ".join(str(item.get("text") or "")[:120] for item in refuted[:3])
        decision["reason"] = f"پیش‌نیاز ضروری رد شد: {texts}"
        return

    if decision.get("decision") != "confirmed":
        return
    unresolved = [item for item in relevant if item.get("status") != "satisfied"]
    if not unresolved:
        return
    decision["decision"] = "unknown"
    decision["decision_label"] = DECISION_LABELS["unknown"]
    decision["ruled_out_reason_key"] = None
    texts = "؛ ".join(str(item.get("text") or "")[:110] for item in unresolved[:4])
    previous = str(decision.get("reason") or "").strip()
    decision["reason"] = (
        f"برای «تأیید شده» همه پیش‌نیازها باید تأیید شده باشند؛ "
        f"{len(unresolved)} پیش‌نیاز هنوز نامشخص است: {texts}"
        + (f" — دلیل مدل: {previous}" if previous else "")
    )


def _score_decision(decision: dict, hit: search.CveHit | None) -> None:
    """محاسبه اثر، ریسک، احتمال صدق و امتیاز یک CVE."""
    impact = str(decision.get("impact") or "").strip()
    if not impact and hit is not None:
        vuln_types = list(getattr(hit, "vulnerability_type", None) or [])
        if vuln_types:
            impact = "؛ ".join(vuln_types[:3])
        elif getattr(hit, "title", ""):
            impact = str(hit.title)[:160]
    decision["impact"] = impact or "اثر نامشخص (رکورد اثر را صریح نگفته است)"

    risk = _risk_score(hit)
    decision["risk_score"] = risk

    probability = _applicability_score(decision)
    decision["applicability_score"] = probability
    decision["applicability"] = _applicability_label(probability)
    decision["applicability_label"] = decision["applicability"]

    if decision.get("decision") in {"ruled_out", "not_related"}:
        decision["score"] = 0.0
    else:
        # امتیاز = ۰٫۶۵ × احتمال صدق + ۰٫۳۵ × (ریسک/۱۰)
        decision["score"] = round(0.65 * probability + 0.35 * (risk / 10.0), 2)


def _risk_score(hit: search.CveHit | None) -> float:
    """امتیاز ریسک ۰ تا ۱۰: CVSS (وگرنه شدت) + ۰٫۷ اگر KEV باشد (سقف ۱۰)."""
    risk = None
    if hit is not None:
        cvss = getattr(hit, "cvss_score", None)
        try:
            if cvss is not None:
                risk = float(cvss)
        except (TypeError, ValueError):
            risk = None
        if risk is None:
            severity = str(getattr(hit, "severity", "") or "").lower()
            risk = _SEVERITY_RISK.get(severity, _DEFAULT_RISK)
        if getattr(hit, "kev", False):
            risk += _KEV_BOOST
    if risk is None:
        risk = _DEFAULT_RISK
    return round(max(0.0, min(10.0, risk)), 1)


def _applicability_score(decision: dict) -> float:
    """احتمال صدق ۰ تا ۱ طبق DESIGN: پایه(verdict) + تعدیل پیش‌نیازها."""
    verdict = str(decision.get("version_hint") or "unknown")
    base = APPLICABILITY_BASE.get(verdict, 0.35)
    if decision.get("decision") in {"ruled_out", "not_related"}:
        return 0.0
    statuses = [item.get("status") for item in decision.get("preconditions", [])]
    required = [status for status in statuses if status != "not_applicable"]
    if "refuted" in required:
        base -= _REFUTED_PENALTY
    elif required and all(status == "satisfied" for status in required):
        base += _SATISFIED_BONUS
    elif "unknown" in required:
        base = min(base, _UNKNOWN_GATE_CAP)
    if decision.get("decision") == "unknown":
        base = min(base, _UNKNOWN_GATE_CAP)
    return round(max(0.0, min(1.0, base)), 2)


def _applicability_label(probability: float) -> str:
    """برچسب احتمال صدق از عدد: ≥۰٫۷۵ بالا، ≥۰٫۴۵ متوسط، ≥۰٫۱۵ کم، وگرنه نامشخص."""
    for threshold, label in _APPLICABILITY_THRESHOLDS:
        if probability >= threshold:
            return label
    return "unknown"


def _merge_shared_checks(decisions: dict[str, dict]) -> None:
    """ادغام بررسی‌های یکسان بین CVEها (also_resolves) و آوردن بررسی مشترک به اول."""
    by_action: dict[str, set[str]] = {}
    for cve_id, decision in decisions.items():
        for check in decision.get("checks", []):
            by_action.setdefault(_check_key(check), set()).add(cve_id.upper())
    for cve_id, decision in decisions.items():
        checks = decision.get("checks", [])
        for check in checks:
            others = (by_action.get(_check_key(check)) or set()) - {cve_id.upper()}
            merged = set(_cve_list(check.get("also_resolves"))) | others
            merged.discard(cve_id.upper())
            check["also_resolves"] = sorted(merged)
        # اول بررسی‌هایی که چند CVE را هم‌زمان روشن می‌کنند
        checks.sort(key=lambda item: -len(item.get("also_resolves") or []))
        decision["checks"] = checks


def _check_key(check: dict) -> str:
    """کلید یکسان‌سازی بررسی‌ها بر اساس متن action."""
    action = str(check.get("action") or "").strip().lower()
    return " ".join(action.split())


def _normalize_decision(item: dict, cve_id: str) -> dict:
    """یکسان‌سازی یک تصمیم CVE با مقادیر مجاز."""
    decision = str(item.get("decision") or "unknown").strip().lower()
    decision = _DECISION_ALIASES.get(decision, decision)
    if decision not in _DECISIONS:
        decision = "unknown"

    applicability = str(item.get("applicability") or "unknown").strip().lower()
    if applicability not in _APPLICABILITY_LEVELS:
        applicability = "unknown"

    reason_key = str(item.get("ruled_out_reason_key") or "").strip().lower()
    if reason_key not in _RULED_OUT_KEYS:
        reason_key = None

    reason = str(item.get("reason") or "").strip() or "دلیل ذکر نشده"
    impact = str(item.get("impact") or "").strip()
    return {
        "cve_id": cve_id,
        "decision": decision,
        "decision_label": DECISION_LABELS[decision],
        "applicability": applicability,
        "impact": impact,
        "reason": reason,
        "ruled_out_reason_key": reason_key,
        "preconditions": _normalize_preconditions(item.get("preconditions")),
        "checks": _normalize_checks(item.get("checks")),
        "conflicts": _normalize_conflicts(item.get("conflicts"), cve_id),
    }


def _normalize_checks(raw_checks) -> list[dict]:
    """یکسان‌سازی بررسی‌های غیرمخرب هر CVE (destructive همیشه false)."""
    if not isinstance(raw_checks, list):
        return []
    normalized = []
    for item in raw_checks:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").strip()
        if not action:
            continue
        normalized.append({
            "for": _string_list(item.get("for")),
            "category": _normalize_category(item.get("category")),
            "action": action,
            "where": str(item.get("where") or "").strip(),
            "expect_if_true": str(item.get("expect_if_true") or "").strip(),
            "expect_if_false": str(item.get("expect_if_false") or "").strip(),
            "destructive": False,
            "also_resolves": _cve_list(item.get("also_resolves")),
        })
    return normalized


def _normalize_preconditions(raw_preconditions) -> list[dict]:
    """یکسان‌سازی پیش‌نیازها با دسته، وضعیت مجاز و شاهد."""
    if not isinstance(raw_preconditions, list):
        return []
    normalized = []
    for item in raw_preconditions:
        if not isinstance(item, dict):
            continue
        text = str(item.get("text") or "").strip()
        if not text:
            continue
        status = str(item.get("status") or "unknown").strip().lower()
        if status not in _PRECONDITION_STATUSES:
            status = "unknown"
        evidence = item.get("evidence")
        if isinstance(evidence, str):
            evidence = [evidence]
        if not isinstance(evidence, list):
            evidence = []
        normalized.append({
            "text": text,
            "category": _normalize_category(item.get("category")),
            "status": status,
            "evidence": [str(entry) for entry in evidence if str(entry).strip()],
        })
    return normalized


def _normalize_category(raw) -> str:
    """نگاشت دسته پیش‌نیاز به یکی از دسته‌های مجاز (پیش‌فرض other)."""
    key = str(raw or "").strip().lower()
    return _CATEGORY_ALIASES.get(key, key if key in _PRECONDITION_CATEGORIES else "other")


def _string_list(raw) -> list[str]:
    """تبدیل مقدار (رشته یا فهرست) به فهرست رشته‌های تمیز."""
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return [str(item).strip() for item in raw if str(item).strip()]


def _cve_list(raw) -> list[str]:
    """فهرست شناسه‌های CVE یکتا و بزرگ‌شده از مقدار ورودی."""
    seen: list[str] = []
    for entry in _string_list(raw):
        cve = entry.upper()
        if cve.startswith("CVE-") and cve not in seen:
            seen.append(cve)
    return seen


def _normalize_final(raw: dict, asset: dict, decisions: dict[str, dict]) -> dict:
    """یکسان‌سازی جمع‌بندی نهایی و ساخت آمار/فهرست نتایج."""
    ordered_results = sorted(
        decisions.values(),
        key=lambda item: (
            item.get("rank") if isinstance(item.get("rank"), int) else 9999,
            _RESULT_ORDER.get(item["decision"], 9),
            item["cve_id"],
        ),
    )
    counts = {key: 0 for key in _DECISIONS}
    for decision in decisions.values():
        counts[decision["decision"]] = counts.get(decision["decision"], 0) + 1

    answer = str(raw.get("answer") or "").strip() or _fallback_answer(asset, ordered_results, counts)
    # تناقض‌های قطعی منابع + تناقض‌های گزارش‌شده مدل
    deterministic_conflicts = _decision_contradictions(decisions)
    contradictions = _merge_contradictions(
        deterministic_conflicts, _normalize_contradictions(raw.get("contradictions")))
    if deterministic_conflicts:
        missing = [item for item in deterministic_conflicts
                   if str(item.get("explanation") or "")[:30] not in answer]
        if missing:
            lines = ["", "تناقض‌های منابع (مبنای تحلیل: منبع مبنا):"]
            for item in missing[:6]:
                lines.append(
                    f"- {item.get('about')}: بین {'، '.join(item.get('between') or [])} — "
                    f"{item.get('explanation')}")
            answer = answer + "\n" + "\n".join(lines)
    status = str(raw.get("status") or "final").strip().lower()
    if status not in {"final", "in_progress"}:
        status = "final"
    stop_reason = str(raw.get("stop_reason") or "").strip() or "همه دسته‌های CVE بررسی شدند."

    return {
        "answer": answer,
        "contradictions": contradictions,
        "changes": _normalize_changes(raw.get("changes")),
        "notes": _normalize_notes(raw.get("notes")),
        "next_checks": _normalize_next_checks(raw.get("next_checks"), ordered_results),
        "status": status,
        "stop_reason": stop_reason,
        "counts": counts,
        "results": ordered_results,
    }


def _normalize_next_checks(raw_next, results: list[dict]) -> list[dict]:
    """یکسان‌سازی بررسی‌های پیشنهادی نهایی؛ بررسی‌های مشترک (چند CVE) اول می‌آیند."""
    merged: dict[str, dict] = {}

    def add(entry: dict) -> None:
        action = str(entry.get("action") or "").strip()
        if not action:
            return
        key = " ".join(action.lower().split())
        cve = str(entry.get("cve") or "").strip().upper()
        also = set(_cve_list(entry.get("also_resolves")))
        current = merged.get(key)
        if current is None:
            merged[key] = {
                "cve": cve,
                "action": action,
                "where": str(entry.get("where") or "").strip(),
                "expect_if_true": str(entry.get("expect_if_true") or "").strip(),
                "expect_if_false": str(entry.get("expect_if_false") or "").strip(),
                "also_resolves": sorted(also - ({cve} if cve else set())),
            }
            return
        other_cves = set(current.get("also_resolves") or [])
        if cve and cve != current.get("cve"):
            other_cves.add(cve)
        other_cves |= also
        other_cves.discard(current.get("cve") or "")
        current["also_resolves"] = sorted(other_cves)
        for field in ("where", "expect_if_true", "expect_if_false"):
            if not current.get(field) and entry.get(field):
                current[field] = str(entry.get(field)).strip()

    # اول بررسی‌هایی که خود مدل در جمع‌بندی اولویت داده
    if isinstance(raw_next, list):
        for item in raw_next:
            if isinstance(item, dict):
                add(item)

    # سپس بررسی‌های ثبت‌شده روی نتایج دسته‌ای (ادغام بررسی‌های مشترک)
    for decision in results:
        if decision.get("decision") in {"ruled_out", "not_related"}:
            continue
        for check in decision.get("checks", []):
            add({
                "cve": decision["cve_id"],
                "action": check.get("action"),
                "where": check.get("where"),
                "expect_if_true": check.get("expect_if_true"),
                "expect_if_false": check.get("expect_if_false"),
                "also_resolves": check.get("also_resolves"),
            })

    def resolved_count(item: dict) -> int:
        return len(item.get("also_resolves") or []) + (1 if item.get("cve") else 0)

    # بررسی‌هایی که چند CVE را هم‌زمان روشن می‌کنند اول می‌آیند
    ordered = sorted(
        merged.values(),
        key=lambda item: (-resolved_count(item), item.get("cve") or "", item.get("action") or ""),
    )
    return ordered[:12]


def _normalize_contradictions(raw) -> list[dict]:
    """یکسان‌سازی فهرست تناقض‌ها."""
    if not isinstance(raw, list):
        return []
    items = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        between = item.get("between")
        if isinstance(between, str):
            between = [between]
        if not isinstance(between, list):
            between = []
        items.append({
            "about": str(item.get("about") or "").strip(),
            "between": [str(entry) for entry in between],
            "explanation": str(item.get("explanation") or "").strip(),
        })
    return items


def _conflict_key(item: dict) -> tuple:
    """کلید یکسان‌سازی یک تناقض (موضوع + طرفین)."""
    about = str(item.get("about") or "").strip().lower()
    between = tuple(sorted(str(name).strip().lower()
                           for name in (item.get("between") or [])))
    return (about, between)


def _normalize_conflicts(raw, cve_id: str) -> list[dict]:
    """یکسان‌سازی تناقض‌های گزارش‌شده مدل برای یک CVE."""
    if not isinstance(raw, list):
        return []
    items: list[dict] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        about = str(item.get("about") or "").strip()
        between = item.get("between")
        if isinstance(between, str):
            between = [between]
        if not isinstance(between, list):
            between = []
        between = [str(entry).strip() for entry in between if str(entry).strip()]
        explanation = str(item.get("explanation") or "").strip()
        if not about or len(between) < 2 or not explanation:
            continue
        entry = {"cve": cve_id, "about": about, "between": between,
                 "explanation": explanation}
        field = str(item.get("field") or "").strip()
        if field:
            entry["field"] = field
        items.append(entry)
    return items


_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _conflict_cves(item: dict) -> set[str]:
    """شناسه‌های CVE مرتبط با یک تناقض."""
    cves = {match.upper() for match in _CVE_ID_RE.findall(
        f"{item.get('about') or ''} {item.get('explanation') or ''}")}
    if item.get("cve"):
        cves.add(str(item.get("cve")).upper())
    return cves


def _conflict_category(item: dict) -> str:
    """دسته موضوعی تناقض (CVSS/شدت/CWE/بازه نسخه/سایر)."""
    field = str(item.get("field") or "").strip().lower()
    if field:
        return field
    text = f"{item.get('about') or ''} {item.get('explanation') or ''}".lower()
    if "cvss" in text:
        return "cvss"
    if "cwe" in text:
        return "cwe"
    if "شدت" in text or "severity" in text:
        return "severity"
    if "بازه" in text or "range" in text or "نسخه" in text:
        return "version_range"
    return "other"


def _is_duplicate_conflict(item: dict, existing: list[dict]) -> bool:
    """آیا این تناقض تکراری یکی از تناقض‌های قبلی است؟

    تکراری وقتی است که هم‌CVE، هم‌دسته (CVSS/شدت/CWE/بازه) و منابع درگیر
    بین آن‌ها مشترک/زیرمجموعه باشند (مدل و کد ممکن است یک تناقض را با متن متفاوت بیاورند).
    """
    cves = _conflict_cves(item)
    category = _conflict_category(item)
    sources = {str(name).strip().lower() for name in (item.get("between") or []) if str(name).strip()}
    for other in existing:
        if _conflict_category(other) != category:
            continue
        other_cves = _conflict_cves(other)
        if cves and other_cves and not (cves & other_cves):
            continue
        other_sources = {str(name).strip().lower()
                         for name in (other.get("between") or []) if str(name).strip()}
        if not sources or not other_sources or (sources & other_sources) or sources <= other_sources or other_sources <= sources:
            return True
    return False


def _merge_conflicts(*groups) -> list[dict]:
    """ادغام فهرست‌های تناقض یک CVE بدون تکرار (اولویت با گروه‌های اول)."""
    merged: list[dict] = []
    for group in groups:
        for item in group or []:
            if not isinstance(item, dict):
                continue
            between = item.get("between") or []
            if not item.get("about") or len(between) < 2 or not item.get("explanation"):
                continue
            if _is_duplicate_conflict(item, merged):
                continue
            merged.append(item)
    return merged


def _decision_contradictions(decisions: dict[str, dict]) -> list[dict]:
    """ساخت تناقض‌های سطح گزارش از تناقض‌های منابع هر تصمیم."""
    items: list[dict] = []
    for cve_id, decision in decisions.items():
        for conflict in decision.get("conflicts") or []:
            about = str(conflict.get("about") or "").strip()
            explanation = str(conflict.get("explanation") or "").strip()
            between = conflict.get("between") or []
            if not about or len(between) < 2 or not explanation:
                continue
            if cve_id and cve_id.upper() not in about.upper():
                about = f"{cve_id} — {about}"
            items.append({
                "about": about,
                "between": list(between),
                "explanation": explanation,
            })
    return items


def _merge_contradictions(*groups) -> list[dict]:
    """ادغام تناقض‌ها بدون تکرار (قطعی‌ها اول)."""
    merged: list[dict] = []
    for group in groups:
        for item in group or []:
            if not isinstance(item, dict):
                continue
            if not item.get("about") or len(item.get("between") or []) < 2 or not item.get("explanation"):
                continue
            if _is_duplicate_conflict(item, merged):
                continue
            merged.append(item)
    return merged


def _normalize_changes(raw) -> list[dict]:
    """یکسان‌سازی فهرست تغییرات تصمیم‌ها."""
    if not isinstance(raw, list):
        return []
    items = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        items.append({
            "cve": str(item.get("cve") or "").strip(),
            "reason": str(item.get("reason") or "").strip(),
        })
    return items


def _normalize_notes(raw) -> list[str]:
    """یکسان‌سازی یادداشت‌های نهایی."""
    if not isinstance(raw, list):
        return []
    return [str(item).strip() for item in raw if str(item).strip()]


def _fallback_answer(asset: dict, results: list[dict], counts: dict[str, int]) -> str:
    """ساخت پاسخ نهایی ساده وقتی جمع‌بندی مدل در دسترس نیست."""
    product = asset.get("product") or "نامشخص"
    version = asset.get("version") or ""
    lines = [f"دارایی تشخیص‌داده‌شده: {product} {version}".strip()]
    lines.append(
        f"بررسی {len(results)} CVE: تأیید شده {counts.get('confirmed', 0)}، "
        f"نامشخص {counts.get('unknown', 0)}، "
        f"رد شده {counts.get('ruled_out', 0)}، نامرتبط {counts.get('not_related', 0)}."
    )
    confirmed = [item["cve_id"] for item in results if item["decision"] == "confirmed"]
    if confirmed:
        lines.append("CVEهای تأیید شده: " + ", ".join(confirmed))
    return "\n".join(lines)


def _hit_as_dict(hit: search.CveHit) -> dict:
    """تبدیل CveHit به دیکشنری برای ارسال به UI (همه منابع + منبع مبنا + تناقض‌ها)."""
    return {
        "cve_id": hit.cve_id,
        "title": hit.title,
        "description": hit.description,
        "source_name": hit.source_name,
        "source_url": hit.source_url,
        "sources": hit.sources,
        "basis_source": hit.basis_source,
        "source_conflicts": hit.source_conflicts,
        "severity": hit.severity,
        "cvss_score": hit.cvss_score,
        "kev": hit.kev,
        "cwe": hit.cwe,
        "chunk_id": hit.chunk_id,
    }
