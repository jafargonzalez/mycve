"""ساخت گزارش مطابق قالب `challenge/report.schema.json` + اعتبارسنجی آن."""
from __future__ import annotations

import json

from . import config

# مسیر فایل قالب گزارش
SCHEMA_PATH = config.PROJECT_ROOT / "challenge" / "report.schema.json"

# نگاشت شدت به امتیاز ریسک (وقتی CVSS در دسترس نیست)
_SEVERITY_RISK = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 3.0,
    "none": 0.0,
}

# مقادیر مجاز قالب
_APPLICABILITY = {"high", "medium", "low", "unknown"}
_PRECONDITION_STATUSES = {"satisfied", "refuted", "unknown", "not_applicable"}
_RULED_OUT_KEYS = {
    "version_out_of_range", "distro_fixed", "vendor_patch_applied",
    "precondition_refuted", "product_mismatch", "other",
}
_FINDING_DECISIONS = {"vulnerable", "suspicious", "unknown"}
_DECISION_ORDER = {"vulnerable": 0, "suspicious": 1, "unknown": 2}
_DEFAULT_APPLICABILITY = {"vulnerable": "high", "suspicious": "medium", "unknown": "unknown"}

# سقف تعداد یافته‌ها طبق قالب
_MAX_FINDINGS = 15


def build_report(asset: dict, hits: list[dict], results: list[dict], final: dict,
                 usage: dict | None = None, scenario: str = "chat",
                 round_no: int = 1) -> dict:
    """ساخت گزارش یک دور از خروجی تحلیل (asset، رکوردها، تصمیم‌ها، جمع‌بندی)."""
    hits_by_cve = {str(hit.get("cve_id") or "").upper(): hit for hit in hits}

    findings: list[dict] = []
    ruled_out: list[dict] = []
    for item in results:
        cve_id = str(item.get("cve_id") or "").upper()
        decision = str(item.get("decision") or "unknown").lower()
        hit = hits_by_cve.get(cve_id, {})
        if decision in _FINDING_DECISIONS:
            findings.append(_build_finding(item, hit))
        else:
            ruled_out.append(_build_ruled_out(item, hit))

    # مرتب‌سازی و رتبه‌دهی یافته‌ها + سقف ۱۵ مورد
    findings.sort(key=lambda f: (
        _DECISION_ORDER.get(f.get("_decision", "unknown"), 9),
        -(f.get("risk") or 0),
        f.get("cve") or "",
    ))
    findings = findings[:_MAX_FINDINGS]
    for index, finding in enumerate(findings, start=1):
        finding["rank"] = index

    status = str(final.get("status") or "final").lower()
    if status not in {"final", "in_progress"}:
        status = "final"

    report = {
        "scenario": scenario,
        "round": max(1, min(3, int(round_no))),
        "status": status,
        "stop_reason": str(final.get("stop_reason") or "").strip(),
        "assets": [_build_asset(asset)],
        "findings": [_sorted_finding(f) for f in findings],
        "ruled_out": ruled_out,
        "changes": _build_changes(final.get("changes")),
        "contradictions": _build_contradictions(final.get("contradictions")),
        "notes": [str(note) for note in (final.get("notes") or []) if str(note).strip()],
        "usage": _build_usage(usage),
    }
    return report


def validate_report(report: dict) -> list[str]:
    """اعتبارسنجی گزارش با `report.schema.json`؛ فهرست خطاها (خالی = معتبر)."""
    try:
        import jsonschema
    except ImportError:
        return []
    if not SCHEMA_PATH.exists():
        return []
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    errors = []
    for error in validator.iter_errors(report):
        path = ".".join(str(part) for part in error.absolute_path) or "(root)"
        errors.append(f"{path}: {error.message}")
    return errors


def report_to_json(report: dict) -> str:
    """تبدیل گزارش به JSON خوانا برای نمایش و دانلود."""
    return json.dumps(report, ensure_ascii=False, indent=2)


# ------------------------------------------------------------------ بخش‌های گزارش
def _build_asset(asset: dict) -> dict:
    """ساخت مورد `assets` مطابق قالب."""
    product = str(asset.get("product") or "").strip() or "unknown"
    version = str(asset.get("version") or "").strip() or None
    confidence = asset.get("confidence")
    try:
        confidence = max(0.0, min(1.0, float(confidence)))
    except (TypeError, ValueError):
        confidence = 0.0
    return {
        "input": str(asset.get("input_text") or "").strip(),
        "product": product,
        "version": version,
        "confidence": round(confidence, 2),
    }


def _build_finding(item: dict, hit: dict) -> dict:
    """ساخت یک مورد `findings` از تصمیم CVE و رکورد منبع آن."""
    decision = str(item.get("decision") or "unknown").lower()
    applicability = str(item.get("applicability") or "").lower()
    if applicability not in _APPLICABILITY:
        applicability = _DEFAULT_APPLICABILITY.get(decision, "unknown")

    risk = _risk_for(hit)
    preconditions = _clean_preconditions(item.get("preconditions"))
    checks = _clean_checks(item.get("checks"))
    sources = _sources_for(hit)

    return {
        "rank": 0,
        "cve": str(item.get("cve_id") or "").upper(),
        "applicability_label": applicability,
        "risk": risk,
        "why": str(item.get("reason") or "").strip() or "دلیل ذکر نشده",
        "preconditions": preconditions,
        "checks": checks,
        "sources": sources,
        "_decision": decision,
    }


def _sorted_finding(finding: dict) -> dict:
    """حذف کلید داخلی موقت از یافته و مرتب‌سازی کلیدها."""
    item = {key: value for key, value in finding.items() if not key.startswith("_")}
    return {
        "rank": item["rank"],
        "cve": item["cve"],
        "applicability_label": item["applicability_label"],
        "risk": item["risk"],
        "why": item["why"],
        "preconditions": item["preconditions"],
        "checks": item["checks"],
        "sources": item["sources"],
    }


def _risk_for(hit: dict) -> float:
    """امتیاز ریسک ۰ تا ۱۰ از CVSS یا نگاشت شدت."""
    cvss = hit.get("cvss_score")
    try:
        if cvss is not None:
            return round(max(0.0, min(10.0, float(cvss))), 1)
    except (TypeError, ValueError):
        pass
    severity = str(hit.get("severity") or "").lower()
    return round(_SEVERITY_RISK.get(severity, 5.0), 1)


def _clean_preconditions(raw) -> list[dict]:
    """یکسان‌سازی پیش‌نیازها مطابق قالب (text/status/evidence)."""
    if not isinstance(raw, list):
        return []
    cleaned = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        text = str(item.get("text") or "").strip()
        if not text:
            continue
        status = str(item.get("status") or "unknown").lower()
        if status not in _PRECONDITION_STATUSES:
            status = "unknown"
        evidence = item.get("evidence")
        if isinstance(evidence, str):
            evidence = [evidence]
        if not isinstance(evidence, list):
            evidence = []
        cleaned.append({
            "text": text,
            "status": status,
            "evidence": [str(entry) for entry in evidence],
        })
    return cleaned


def _clean_checks(raw) -> list[dict]:
    """یکسان‌سازی بررسی‌ها مطابق قالب (destructive همیشه false)."""
    if not isinstance(raw, list):
        return []
    cleaned = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").strip()
        if not action:
            continue
        cleaned.append({
            "action": action,
            "expect_if_true": str(item.get("expect_if_true") or "").strip(),
            "expect_if_false": str(item.get("expect_if_false") or "").strip(),
            "destructive": False,
        })
    return cleaned


def _sources_for(hit: dict) -> list[dict]:
    """ساخت `sources` با حداقل یک مورد (منبع + لینک + شناسه تکه)."""
    source = str(hit.get("source_name") or "").strip() or "knowledge_base"
    entry = {"source": source}
    url = str(hit.get("source_url") or "").strip()
    if url:
        entry["url"] = url
    chunk_id = str(hit.get("chunk_id") or "").strip()
    if chunk_id:
        entry["chunk_id"] = chunk_id
    return [entry]


def _build_ruled_out(item: dict, hit: dict) -> dict:
    """ساخت یک مورد `ruled_out` (شامل تصمیم not_related)."""
    decision = str(item.get("decision") or "").lower()
    reason_key = str(item.get("ruled_out_reason_key") or "").lower()
    if decision == "not_related":
        reason_key = "product_mismatch"
    if reason_key not in _RULED_OUT_KEYS:
        reason_key = "other"
    entry = {
        "cve": str(item.get("cve_id") or "").upper(),
        "reason": str(item.get("reason") or "").strip() or "دلیل ذکر نشده",
        "reason_key": reason_key,
    }
    evidence = _evidence_for(item, hit)
    if evidence:
        entry["evidence"] = evidence
    return entry


def _evidence_for(item: dict, hit: dict) -> list[str]:
    """جمع‌آوری شاهدها برای مورد ردشده (نتیجه مقایسه نسخه/لینک منبع)."""
    evidence: list[str] = []
    hint = item.get("version_hint")
    if hint:
        evidence.append(f"version_hint:{hint}")
    url = str(hit.get("source_url") or "").strip()
    if url:
        evidence.append(url)
    return evidence


def _build_changes(raw) -> list[dict]:
    """ساخت `changes` مطابق قالب (cve و reason الزامی)."""
    if not isinstance(raw, list):
        return []
    items = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve") or "").strip()
        reason = str(item.get("reason") or "").strip()
        if not cve or not reason:
            continue
        entry = {"cve": cve, "reason": reason}
        for key in ("from_rank", "to_rank"):
            value = item.get(key)
            if isinstance(value, int):
                entry[key] = value
        items.append(entry)
    return items


def _build_contradictions(raw) -> list[dict]:
    """ساخت `contradictions` مطابق قالب (between حداقل ۲ مورد)."""
    if not isinstance(raw, list):
        return []
    items = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        about = str(item.get("about") or "").strip()
        between = item.get("between")
        if isinstance(between, str):
            between = [between]
        if not isinstance(between, list):
            between = []
        between = [str(entry) for entry in between if str(entry).strip()]
        explanation = str(item.get("explanation") or "").strip()
        if not about or len(between) < 2 or not explanation:
            continue
        items.append({"about": about, "between": between, "explanation": explanation})
    return items


def _build_usage(usage: dict | None) -> dict:
    """ساخت `usage` مطابق قالب (tool_calls و seconds الزامی)."""
    usage = usage or {}
    try:
        tool_calls = max(0, int(usage.get("tool_calls") or 0))
    except (TypeError, ValueError):
        tool_calls = 0
    try:
        seconds = max(0.0, float(usage.get("seconds") or 0.0))
    except (TypeError, ValueError):
        seconds = 0.0
    return {"tool_calls": tool_calls, "seconds": round(seconds, 1)}
