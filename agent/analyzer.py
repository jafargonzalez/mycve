"""خط لوله اصلی: تحلیل اولیه -> جستجوی ۵۰ CVE -> بررسی دسته‌ای با LLM -> جمع‌بندی."""
from __future__ import annotations

import json
import time
from typing import Generator

from . import baseline, config, llm, prompts, query_builder, report, search, version_hint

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
_APPLICABILITY_LEVELS = {"high", "medium", "low", "unknown"}
_PRECONDITION_STATUSES = {"satisfied", "refuted", "unknown", "not_applicable"}
_RULED_OUT_KEYS = {"version_out_of_range", "distro_fixed", "vendor_patch_applied",
                   "precondition_refuted", "product_mismatch", "other"}

# ترتیب نمایش تصمیم‌ها در نتایج نهایی
_RESULT_ORDER = {"confirmed": 0, "unknown": 1, "ruled_out": 2, "not_related": 3}


def stream_analysis(user_message: str) -> Generator[dict, None, None]:
    """اجرای تحلیل به‌صورت استریم و yield کردن رویدادها برای UI."""
    started_at = time.time()
    model_calls = 0

    # ۰) بیس‌لاین قطعی (بدون LLM): تشخیص دارایی -> جستجو -> مقایسه نسخه -> امتیاز -> رتبه
    yield {"type": "status", "value": "بیس‌لاین قطعی: تشخیص دارایی و مقایسه نسخه..."}
    baseline_result = baseline.run_baseline(user_message)
    yield {"type": "baseline", "value": baseline_result}
    baseline_by_cve = _baseline_index(baseline_result)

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

    # ۲) جستجوی هیبریدی: ۵۰ رکورد CVE برتر (یکتا بر اساس شناسه)
    yield {"type": "status", "value": "جستجوی هیبریدی در پایگاه دانش..."}
    hits = _unique_hits(search.search_cves(asset["search_query"]))
    yield {"type": "hits", "value": [_hit_as_dict(hit) for hit in hits]}

    # ۳) بررسی دسته‌ای: هر بار چند CVE همراه با خلاصه تصمیمات قبلی
    decisions: dict[str, dict] = {}
    carry_summary = ""
    batches = [hits[i:i + config.BATCH_SIZE] for i in range(0, len(hits), config.BATCH_SIZE)]

    for batch_index, batch in enumerate(batches, start=1):
        step_title = f"بررسی دسته {batch_index} از {len(batches)} ({len(batch)} مورد)"
        batch_prompt = _build_batch_prompt(
            user_message, asset, batch, decisions, carry_summary, baseline_by_cve)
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

    # ۵) ساخت گزارش مطابق قالب challenge/report.schema.json
    usage = {"tool_calls": model_calls, "seconds": time.time() - started_at}
    hit_dicts = [_hit_as_dict(hit) for hit in hits]
    report_data = report.build_report(
        asset, hit_dicts, final_result["results"], final_result, usage=usage)
    final_result["report"] = report_data
    final_result["report_errors"] = report.validate_report(report_data)
    yield {"type": "final", "value": final_result}


def analyze_user_message(user_message: str) -> dict:
    """نسخه بدون استریم: همه رویدادها را اجرا و خروجی نهایی را برمی‌گرداند."""
    asset: dict = {}
    hits: list[dict] = []
    final: dict = {}
    baseline_result: dict = {}
    for event in stream_analysis(user_message):
        if event["type"] == "asset":
            asset = event["value"]
        elif event["type"] == "hits":
            hits = event["value"]
        elif event["type"] == "baseline":
            baseline_result = event["value"]
        elif event["type"] == "final":
            final = event["value"]
    return {"user_message": user_message, "asset": asset, "hits": hits,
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
                        decisions: dict[str, dict], carry_summary: str,
                        baseline_by_cve: dict[str, dict] | None = None) -> str:
    """ساخت ورودی مدل برای بررسی یک دسته CVE (به‌همراه نتیجه بیس‌لاین)."""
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
        lines.append(_format_hit_for_model(
            index, hit, asset.get("version"), (baseline_by_cve or {}).get(hit.cve_id.upper())))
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


def _format_hit_for_model(index: int, hit: search.CveHit, version: str | None,
                          baseline_entry: dict | None = None) -> str:
    """نمایش خلاصه یک رکورد CVE برای پرامپت مدل (نسخه + بیس‌لاین)."""
    ranges_text = json.dumps(hit.affected_ranges, ensure_ascii=False)
    unaffected_text = json.dumps(hit.unaffected_ranges, ensure_ascii=False)
    fixed_text = json.dumps(hit.fixed, ensure_ascii=False)
    hint = version_hint.version_hint(version, hit.product_key, hit.affected_ranges)
    baseline_line = _format_baseline_line(baseline_entry)
    return (
        f"\n[{index}] {hit.cve_id} | {hit.title}\n"
        f"توضیح: {hit.description}\n"
        f"شدت: {hit.severity or 'نامشخص'} | CVSS: {hit.cvss_score} | KEV: {hit.kev}\n"
        f"نشانه مقایسه قطعی نسخه: {hint} (نسخه کاربر: {version or 'نامشخص'})\n"
        f"{baseline_line}\n"
        f"بازه‌های آسیب‌پذیر: {ranges_text}\n"
        f"بازه‌های غیرآسیب‌پذیر: {unaffected_text}\n"
        f"نسخه‌های وصله‌شده: {fixed_text}\n"
        f"منبع: {hit.source_name} - {hit.source_url}"
    )


def _baseline_index(baseline_result: dict) -> dict[str, dict]:
    """نمایه CVEها از خروجی بیس‌لاین برای ارجاع سریع در پرامپت."""
    index: dict[str, dict] = {}
    for entry in baseline_result.get("findings") or []:
        index[str(entry.get("cve") or "").upper()] = entry
    for entry in baseline_result.get("ruled_out") or []:
        index[str(entry.get("cve") or "").upper()] = entry
    return index


def _format_baseline_line(entry: dict | None) -> str:
    """خط خلاصه نتیجه بیس‌لاین قطعی برای یک CVE در پرامپت."""
    if not entry:
        return "نتیجه بیس‌لاین قطعی: ثبت نشده"
    return (
        f"نتیجه بیس‌لاین قطعی: تصمیم={entry.get('decision')} | "
        f"version_applicability={entry.get('version_applicability')} | "
        f"applicability_score={entry.get('applicability_score')} | "
        f"risk_score={entry.get('risk_score')} | score={entry.get('score')}"
    )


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
        lines.append(
            f"- {cve_id}: {decision.get('decision')} (احتمال: {decision.get('applicability')})"
            f" | دلیل: {decision.get('reason')}"
            f" | پیش‌نیازها: {preconditions or 'ندارد'}"
            f" | بررسی‌های پیشنهادی: {checks or 'ندارد'}"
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
        normalized.append(_apply_version_hint(decision, hit, asset))
    return normalized


def _apply_version_hint(decision: dict, hit: search.CveHit, asset: dict) -> dict:
    """اعمال نتیجه مقایسه قطعی نسخه (upstream + بک‌پورت توزیع) روی تصمیم مدل."""
    comparison = version_hint.compare(asset, _hit_for_compare(hit))
    decision["version_hint"] = comparison.verdict
    if comparison.verdict == "out_of_range" and decision["decision"] in {"unknown", "confirmed"}:
        decision["decision"] = "ruled_out"
        decision["decision_label"] = DECISION_LABELS["ruled_out"]
        decision["reason"] = (
            f"نسخه {asset.get('version')} خارج از بازه آسیب‌پذیر این CVE است "
            "(مقایسه قطعی نسخه)."
        )
        decision["ruled_out_reason_key"] = "version_out_of_range"
    elif comparison.verdict == "distro_fixed" and decision["decision"] in {"unknown", "confirmed"}:
        decision["decision"] = "ruled_out"
        decision["decision_label"] = DECISION_LABELS["ruled_out"]
        decision["reason"] = comparison.detail
        decision["ruled_out_reason_key"] = "distro_fixed"
    return decision


def _hit_for_compare(hit: search.CveHit) -> dict:
    """تبدیل CveHit به دیکشنری مورد نیاز مقایسه قطعی نسخه."""
    return {
        "product_key": hit.product_key,
        "affected_ranges": hit.affected_ranges,
        "unaffected_ranges": hit.unaffected_ranges,
        "fixed": hit.fixed,
    }


def _normalize_decision(item: dict, cve_id: str) -> dict:
    """یکسان‌سازی یک تصمیم CVE با مقادیر مجاز."""
    decision = str(item.get("decision") or "unknown").strip().lower()
    if decision not in _DECISIONS:
        decision = "unknown"

    applicability = str(item.get("applicability") or "unknown").strip().lower()
    if applicability not in _APPLICABILITY_LEVELS:
        applicability = "unknown"

    reason_key = str(item.get("ruled_out_reason_key") or "").strip().lower()
    if reason_key not in _RULED_OUT_KEYS:
        reason_key = None

    reason = str(item.get("reason") or "").strip() or "دلیل ذکر نشده"
    return {
        "cve_id": cve_id,
        "decision": decision,
        "decision_label": DECISION_LABELS[decision],
        "applicability": applicability,
        "reason": reason,
        "ruled_out_reason_key": reason_key,
        "preconditions": _normalize_preconditions(item.get("preconditions")),
        "checks": _normalize_checks(item.get("checks")),
    }


def _normalize_checks(raw_checks) -> list[dict]:
    """یکسان‌سازی دستورها/بررسی‌های غیرمخرب هر CVE (destructive همیشه false)."""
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
            "action": action,
            "expect_if_true": str(item.get("expect_if_true") or "").strip(),
            "expect_if_false": str(item.get("expect_if_false") or "").strip(),
            "destructive": False,
        })
    return normalized


def _normalize_preconditions(raw_preconditions) -> list[dict]:
    """یکسان‌سازی پیش‌نیازها با وضعیت‌های مجاز و شاهد."""
    if not isinstance(raw_preconditions, list):
        return []
    normalized = []
    for item in raw_preconditions:
        if not isinstance(item, dict):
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
            "text": str(item.get("text") or "").strip(),
            "status": status,
            "evidence": [str(entry) for entry in evidence],
        })
    return normalized


def _normalize_final(raw: dict, asset: dict, decisions: dict[str, dict]) -> dict:
    """یکسان‌سازی جمع‌بندی نهایی و ساخت آمار/فهرست نتایج."""
    ordered_results = sorted(
        decisions.values(),
        key=lambda item: (_RESULT_ORDER.get(item["decision"], 9), item["cve_id"]),
    )
    counts = {key: 0 for key in _DECISIONS}
    for decision in decisions.values():
        counts[decision["decision"]] = counts.get(decision["decision"], 0) + 1

    answer = str(raw.get("answer") or "").strip() or _fallback_answer(asset, ordered_results, counts)
    status = str(raw.get("status") or "final").strip().lower()
    if status not in {"final", "in_progress"}:
        status = "final"
    stop_reason = str(raw.get("stop_reason") or "").strip() or "همه دسته‌های CVE بررسی شدند."

    return {
        "answer": answer,
        "contradictions": _normalize_contradictions(raw.get("contradictions")),
        "changes": _normalize_changes(raw.get("changes")),
        "notes": _normalize_notes(raw.get("notes")),
        "next_checks": _normalize_next_checks(raw.get("next_checks"), ordered_results),
        "status": status,
        "stop_reason": stop_reason,
        "counts": counts,
        "results": ordered_results,
    }


def _normalize_next_checks(raw_next, results: list[dict]) -> list[dict]:
    """یکسان‌سازی بررسی‌های پیشنهادی نهایی (ادغام خروجی مدل + checks دسته‌ای)."""
    checks: list[dict] = []
    seen: set[str] = set()

    # اول بررسی‌هایی که خود مدل در جمع‌بندی اولویت داده
    if isinstance(raw_next, list):
        for item in raw_next:
            if not isinstance(item, dict):
                continue
            action = str(item.get("action") or "").strip()
            if not action or action in seen:
                continue
            seen.add(action)
            checks.append({
                "cve": str(item.get("cve") or "").strip(),
                "action": action,
                "expect_if_true": str(item.get("expect_if_true") or "").strip(),
                "expect_if_false": str(item.get("expect_if_false") or "").strip(),
            })

    # سپس بررسی‌های ثبت‌شده روی نتایج دسته‌ای (بدون تکرار)
    for decision in results:
        if decision.get("decision") in {"ruled_out", "not_related"}:
            continue
        for check in decision.get("checks", []):
            action = check["action"]
            if action in seen:
                continue
            seen.add(action)
            checks.append({
                "cve": decision["cve_id"],
                "action": action,
                "expect_if_true": check.get("expect_if_true", ""),
                "expect_if_false": check.get("expect_if_false", ""),
            })
            if len(checks) >= 12:
                return checks
    return checks[:12]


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
    """تبدیل CveHit به دیکشنری برای ارسال به UI."""
    return {
        "cve_id": hit.cve_id,
        "title": hit.title,
        "description": hit.description,
        "source_name": hit.source_name,
        "source_url": hit.source_url,
        "severity": hit.severity,
        "cvss_score": hit.cvss_score,
        "chunk_id": hit.chunk_id,
    }
