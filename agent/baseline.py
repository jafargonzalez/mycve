"""بیس‌لاین قطعی (بدون LLM) برای تحلیل اولیه بند ۵.۱.

لایه‌ها:
۱) تشخیص دارایی از ورودی نامرتب (با confidence) — قطعی
۲) مقایسه نسخه و Backport توزیع — قطعی (`version_hint.compare`)
۳) applicability_score — قواعد ثابت و قابل توضیح
۴) risk_score — از CVSS/شدت، با KEV جدا از شدت
۵) رتبه‌بندی — `score = applicability_score * risk_score`

خروجی یک JSON ساده است تا دقتش با حالت LLM قابل مقایسه باشد.
"""
from __future__ import annotations

import json
import time

from src import assets as asset_detection

from . import config, search, version_hint

# لایه ۳: جدول امتیاز احتمال صدق (applicability_score) — ثابت و قابل توضیح
APPLICABILITY_SCORES = {
    "in_range": 0.6,       # نسخه در بازه است؛ پیش‌نیازها هنوز نامشخص‌اند
    "unknown": 0.25,       # نتیجه مقایسه نامعین (بازه/نسخه نامعلوم)
    "no_range": 0.25,      # رکورد برای این محصول بازه‌ای ندارد
    "no_version": 0.2,     # نسخه کاربر اعلام نشده
    "out_of_range": 0.0,   # خارج از بازه (رد شده)
    "distro_fixed": 0.0,   # توسط توزیع وصله شده (رد شده)
    "not_related": 0.0,    # محصول/کامپوننت متفاوت
}

# لایه ۴: امتیاز ریسک پیش‌فرض از شدت، وقتی CVSS در دسترس نیست
SEVERITY_RISK = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "none": 0.0}

# نتیجه‌هایی که در فهرست یافته‌ها (رتبه‌بندی‌شده) می‌مانند
_FINDING_VERDICTS = {"in_range", "unknown", "no_range", "no_version"}

# نگاشت نتیجه مقایسه به تصمیم فنی (چهار حالت: تأیید شده/رد شده/نامرتبط/نامشخص)
_DECISION_BY_VERDICT = {
    "in_range": "confirmed",
    "unknown": "unknown",
    "no_range": "unknown",
    "no_version": "unknown",
    "out_of_range": "ruled_out",
    "distro_fixed": "ruled_out",
    "not_related": "not_related",
}

# نگاشت نتیجه مقایسه به reason_key برای موارد ردشده
_REASON_KEY_BY_VERDICT = {
    "out_of_range": "version_out_of_range",
    "distro_fixed": "distro_fixed",
    "not_related": "product_mismatch",
}


def run_baseline(user_message: str,
                 hits: list[search.CveHit] | list[dict] | None = None) -> dict:
    """اجرای کامل بیس‌لاین: تشخیص دارایی -> جستجو -> مقایسه -> امتیاز -> رتبه‌بندی."""
    started_at = time.time()
    asset = detect_asset(user_message)
    search_query = build_search_query(asset)

    if hits is None:
        hits = search.search_cves(search_query)

    evaluated = evaluate_hits(asset, hits)
    return {
        "mode": "baseline",
        "round": 1,
        "asset": asset,
        "search_query": search_query,
        "counts": evaluated["counts"],
        "findings": evaluated["findings"],
        "ruled_out": evaluated["ruled_out"],
        "usage": {"tool_calls": 1, "seconds": round(time.time() - started_at, 1)},
    }


def detect_asset(user_message: str) -> dict:
    """تشخیص قطعی محصول/نسخه/توزیع از متن نامرتب + میزان اطمینان."""
    detected = asset_detection.recognize(user_message)
    return {
        "input_text": user_message,
        "product_key": detected.product_key,
        "product": detected.product,
        "version": detected.version,
        "package_version": detected.package_version,
        "distro": detected.os_name,
        "os_codename": detected.os_codename,
        "confidence": round(float(detected.confidence), 2),
    }


def build_search_query(asset: dict) -> str:
    """ساخت کوئری انگلیسی ساده از فیلدهای تشخیص‌داده‌شده دارایی."""
    parts = [
        asset.get("product") or "",
        asset.get("version") or "",
        asset.get("distro") or "",
    ]
    query = " ".join(part for part in parts if str(part).strip()).strip()
    return query or str(asset.get("input_text") or "")


def evaluate_hits(asset: dict, hits: list[search.CveHit] | list[dict]) -> dict:
    """ارزیابی قطعی رکوردهای CVE: مقایسه نسخه، امتیازدهی و رتبه‌بندی."""
    findings: list[dict] = []
    ruled_out: list[dict] = []

    for hit in hits:
        item = _hit_to_dict(hit)
        if not item.get("cve_id"):
            continue
        evaluated = _evaluate_hit(asset, item)
        if evaluated["decision"] in {"ruled_out", "not_related"}:
            ruled_out.append(evaluated)
        else:
            findings.append(evaluated)

    # لایه ۵: رتبه‌بندی بر اساس score، سپس KEV، سپس applicability_score، سپس cve
    findings.sort(key=lambda entry: (
        -entry["score"],
        not entry["kev"],
        -entry["applicability_score"],
        entry["cve"],
    ))
    for index, entry in enumerate(findings, start=1):
        entry["rank"] = index

    findings = [_ordered_finding(entry) for entry in findings]
    ruled_out = [_ordered_ruled_out(entry) for entry in ruled_out]

    counts = {
        "total": len(findings) + len(ruled_out),
        "findings": len(findings),
        "ruled_out": sum(1 for entry in ruled_out if entry["decision"] == "ruled_out"),
        "not_related": sum(1 for entry in ruled_out if entry["decision"] == "not_related"),
        "confirmed": sum(1 for entry in findings if entry["decision"] == "confirmed"),
        "unknown": sum(1 for entry in findings if entry["decision"] == "unknown"),
    }
    return {"findings": findings, "ruled_out": ruled_out, "counts": counts}


def _evaluate_hit(asset: dict, hit: dict) -> dict:
    """ارزیابی یک رکورد CVE با لایه‌های ۱ تا ۴ (بدون رتبه)."""
    verdict, detail = _version_verdict(asset, hit)
    decision = _DECISION_BY_VERDICT.get(verdict, "unknown")
    applicability_score = APPLICABILITY_SCORES.get(verdict, 0.25)
    risk_score = _risk_score(hit)
    applicability_label = _applicability_label(verdict, applicability_score)
    score = round(applicability_score * risk_score, 2) if decision not in {"ruled_out", "not_related"} else 0.0

    entry = {
        "rank": None,
        "cve": str(hit.get("cve_id") or "").upper(),
        "decision": decision,
        "applicability_label": applicability_label,
        "applicability_score": round(applicability_score, 2),
        "risk_score": risk_score,
        "score": score,
        "cvss": hit.get("cvss_score"),
        "severity": hit.get("severity") or "",
        "kev": bool(hit.get("kev")),
        "version_applicability": verdict,
        "why": detail,
        "sources": _sources_for(hit),
    }
    if decision in {"ruled_out", "not_related"}:
        entry["reason_key"] = _REASON_KEY_BY_VERDICT.get(verdict, "other")
        entry["evidence"] = [f"version:{verdict}"] + (
            [hit["source_url"]] if hit.get("source_url") else [])
    return entry


def _version_verdict(asset: dict, hit: dict) -> tuple[str, str]:
    """نتیجه مقایسه قطعی نسخه/بک‌پورت؛ یا not_related برای محصول متفاوت."""
    asset_key = str(asset.get("product_key") or "").strip().lower()
    hit_key = str(hit.get("product_key") or "").strip().lower()
    if asset_key and asset_key != "unknown" and hit_key and asset_key != hit_key:
        return "not_related", f"این رکورد برای محصول «{hit_key}» است، نه «{asset_key}»"

    comparison = version_hint.compare(asset, hit)
    return comparison.verdict, comparison.detail


def _risk_score(hit: dict) -> float:
    """امتیاز ریسک ۰ تا ۱۰ از CVSS یا نگاشت شدت (بدون دوباره‌شماری با KEV)."""
    cvss = hit.get("cvss_score")
    try:
        if cvss is not None:
            return round(max(0.0, min(10.0, float(cvss))), 1)
    except (TypeError, ValueError):
        pass
    severity = str(hit.get("severity") or "").strip().lower()
    return round(SEVERITY_RISK.get(severity, 5.0), 1)


def _applicability_label(verdict: str, score: float) -> str:
    """برچسب احتمال صدق مطابق قالب گزارش (high/medium/low/unknown)."""
    if verdict in {"unknown", "no_range", "no_version"}:
        return "unknown"
    if verdict == "in_range":
        return "medium" if score < 0.85 else "high"
    return "low"


def _sources_for(hit: dict) -> list[dict]:
    """منبع، لینک و شناسه تکه برای ارجاع."""
    entry = {"source": str(hit.get("source_name") or "").strip() or "knowledge_base"}
    if hit.get("source_url"):
        entry["url"] = hit["source_url"]
    if hit.get("chunk_id"):
        entry["chunk_id"] = hit["chunk_id"]
    return [entry]


def _hit_to_dict(hit: search.CveHit | dict) -> dict:
    """یکسان‌سازی رکورد ورودی (چه CveHit باشد چه dict)."""
    if isinstance(hit, dict):
        return hit
    return {
        "cve_id": hit.cve_id,
        "title": hit.title,
        "description": hit.description,
        "source_name": hit.source_name,
        "source_url": hit.source_url,
        "severity": hit.severity,
        "cvss_score": hit.cvss_score,
        "kev": hit.kev,
        "product_key": hit.product_key,
        "record_id": hit.record_id,
        "chunk_id": hit.chunk_id,
        "affected_ranges": hit.affected_ranges,
        "unaffected_ranges": hit.unaffected_ranges,
        "fixed": hit.fixed,
    }


def _ordered_finding(entry: dict) -> dict:
    """ترتیب کلیدهای خروجی یافته برای خوانایی."""
    return {
        "rank": entry["rank"],
        "cve": entry["cve"],
        "decision": entry["decision"],
        "applicability_label": entry["applicability_label"],
        "applicability_score": entry["applicability_score"],
        "risk_score": entry["risk_score"],
        "score": entry["score"],
        "cvss": entry["cvss"],
        "severity": entry["severity"],
        "kev": entry["kev"],
        "version_applicability": entry["version_applicability"],
        "why": entry["why"],
        "sources": entry["sources"],
    }


def _ordered_ruled_out(entry: dict) -> dict:
    """ترتیب کلیدهای خروجی موارد ردشده/نامرتبط."""
    return {
        "cve": entry["cve"],
        "decision": entry["decision"],
        "reason_key": entry.get("reason_key"),
        "version_applicability": entry["version_applicability"],
        "reason": entry["why"],
        "evidence": entry.get("evidence") or [],
    }


def main() -> None:
    """اجرای CLI: پیام کاربر از آرگومان‌ها -> خروجی JSON در data/baseline_last.json."""
    import sys

    message = " ".join(sys.argv[1:]).strip() or "Apache HTTP Server 2.4.49 on Ubuntu 22.04"
    result = run_baseline(message)
    output_path = config.PROJECT_ROOT / "data" / "baseline_last.json"
    output_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"baseline: {result['counts']['findings']} findings, "
          f"{result['counts']['ruled_out']} ruled_out, "
          f"{result['counts']['not_related']} not_related -> {output_path}")


if __name__ == "__main__":
    main()
