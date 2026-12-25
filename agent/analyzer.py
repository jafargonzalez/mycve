"""خط لوله اصلی: تحلیل اولیه -> جستجوی 30 CVE -> بررسی دسته‌ای با LLM -> جمع‌بندی."""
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
_WEAK_VERSION_CAP = 0.55     # سقف احتمال وقتی نسخه فقط از پاورقی/بنر (شاهد ضعیف) آمده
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
                    session_id: str | None = None,
                    search_limit: int | None = None) -> Generator[dict, None, None]:
    """اجرای ایجنت داده‌محور (توالی ابزارها + وضعیت جاری + پایان صریح).

    حلقه واقعی در `agent.agent_loop` است: در هر گام بر اساس وضعیت فعلی
    (کاندیدهای بررسی‌نشده، تناقض‌های بررسی‌نشده، نسبت ردشده‌ها و ...) ابزار
    بعدی انتخاب می‌شود و رویدادهای `trace`/`state` برای UI منتشر می‌شوند.
    """
    from . import agent_loop  # واردکردن تنبل برای جلوگیری از import چرخه‌ای

    existing = session.get(session_id)
    if existing is not None:
        yield from agent_loop.stream_followup(existing, user_message)
        return
    yield from agent_loop.stream_initial(user_message, session_id or uuid.uuid4().hex,
                                            search_limit=search_limit)


def analyze_user_message(user_message: str, session_id: str | None = None,
                         search_limit: int | None = None) -> dict:
    """نسخه بدون استریم: همه رویدادها را اجرا و خروجی نهایی را برمی‌گرداند."""
    asset: dict = {}
    hits: list[dict] = []
    final: dict = {}
    baseline_result: dict = {}
    resolved_session = session_id or ""
    resume_info: dict = {}
    for event in stream_analysis(user_message, session_id, search_limit=search_limit):
        if event["type"] == "session":
            resolved_session = event["value"]
        elif event["type"] == "resume":
            resume_info = event["value"]
        elif event["type"] == "asset":
            asset = event["value"]
        elif event["type"] == "hits":
            hits = event["value"]
        elif event["type"] == "hits_added":
            hits = list(hits) + list(event["value"] or [])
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


def _version_evidence_text(asset: dict) -> str:
    """توضیح کوتاه کیفیت شاهد نسخه (ضعیف/قوی/نامشخص) برای پرامپت مدل."""
    evidence = str((asset or {}).get("version_evidence") or "unknown").strip().lower()
    hint = str((asset or {}).get("version_evidence_hint") or "").strip()
    if evidence == "weak":
        return f"ضعیف — فقط از {hint or 'پاورقی/بنر'} (قابل تغییر)"
    if evidence == "strong":
        return f"قوی — از {hint or 'منبع معتبر (پنل مدیریت/خروجی بسته)'}"
    return "نامشخص (منبع نسخه مشخص نیست)"


def _build_batch_prompt(user_message: str, asset: dict, batch: list[search.CveHit],
                        decisions: dict[str, dict], carry_summary: str) -> str:
    """ساخت ورودی مدل برای بررسی یک دسته CVE (با نشانه مقایسه قطعی نسخه)."""
    lines = [
        "پیام کاربر:",
        user_message,
        "",
        "تحلیل اولیه دارایی:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'} | کیفیت شاهد: {_version_evidence_text(asset)}",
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
    """خلاصه متنی تصمیمات قبلی برای دادن به مدل در قدم بعد (شامل بررسی‌ها و CVEهای مشترک)."""
    if not decisions:
        return "(هنوز تصمیمی ثبت نشده است)"
    lines = []
    for cve_id, decision in decisions.items():
        reason = str(decision.get("reason") or "")[:160]
        checks = decision.get("checks") or []
        check_bits = []
        for check in checks[:3]:
            action = str(check.get("action") or "").strip()
            if not action:
                continue
            also = _cve_list(check.get("also_resolves"))
            bit = action[:200]
            if also:
                bit += f" [هم‌زمان: {'، '.join(also)}]"
            check_bits.append(bit)
        check_text = (" | بررسی‌ها: " + "؛ ".join(check_bits)) if check_bits else ""
        lines.append(f"- {cve_id}: {decision.get('decision')} | {reason}{check_text}")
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


def _description_parts(text: str, part_chars: int = 900) -> list[str]:
    """شکستن یک توضیح بلند به بخش‌های خوانا (مرز جمله/تکه) بدون حذف هیچ متنی."""
    body = str(text or "").strip()
    if not body:
        return []
    if len(body) <= part_chars:
        return [body]
    parts: list[str] = []
    remaining = body
    while len(remaining) > part_chars:
        window = remaining[:part_chars]
        cut = max(window.rfind("\n"), window.rfind(". "), window.rfind("\u061f"),
                  window.rfind("\u066b"), window.rfind(" "))
        if cut <= part_chars // 2:
            cut = part_chars - 1
        parts.append(remaining[:cut + 1].strip())
        remaining = remaining[cut + 1:].strip()
    if remaining:
        parts.append(remaining)
    return [part for part in parts if part]


def _render_description(label: str, text: str) -> str:
    """نمایش کامل یک توضیح در پرامپت؛ اگر بلند بود به چند بخش تقسیم می‌شود."""
    parts = _description_parts(text)
    if not parts:
        return ""
    if len(parts) == 1:
        return f"{label}: {parts[0]}"
    total = len(parts)
    return "\n".join(
        f"{label} — بخش {index} از {total}: {part}"
        for index, part in enumerate(parts, start=1)
    )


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
        lines.append("    " + _render_description("توضیح متفاوت این منبع", description))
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


def _referenced_cves(hit: search.CveHit) -> list[str]:
    """شناسه CVEهایی که در توضیحات خود رکورد یا منابعش به آن‌ها ارجاع شده است.

    متن‌هایی که فهرست چند CVE یک بولتن/errata هستند (بیش از ۳ شناسه CVE) به‌عنوان
    «ارجاع مشخص» حساب نمی‌شوند تا افزودن CVEها بی‌رویه و پرسر و صدا نشود.
    """
    own = str(getattr(hit, "cve_id", "") or "").upper()
    texts = [str(getattr(hit, "description", "") or "")]
    for entry in (getattr(hit, "sources", None) or []):
        if isinstance(entry, dict) and entry.get("description"):
            texts.append(str(entry.get("description") or ""))
    found: list[str] = []
    for text in texts:
        matches = [match.upper() for match in _CVE_ID_RE.findall(text)]
        if len(set(matches)) > 3:
            continue
        for cve in matches:
            if cve != own and cve not in found:
                found.append(cve)
    return found[:8]


def normalize_add_cves(raw, existing_ids=None, source_cve: str = "") -> list[dict]:
    """یکسان‌سازی درخواست افزودن CVEهای ارجاع‌شده (لیست رشته/دیکشنری یا نگاشت)."""
    known = {str(item).strip().upper() for item in (existing_ids or []) if str(item).strip()}
    source = str(source_cve or "").strip().upper()
    out: list[dict] = []
    seen: set[str] = set()

    def add(entry, default_source: str = "") -> None:
        if isinstance(entry, str):
            cve_id, evidence, referenced_by = entry, "", default_source
        elif isinstance(entry, dict):
            cve_id = str(entry.get("cve_id") or entry.get("cve") or "").strip()
            evidence = str(entry.get("evidence") or entry.get("why")
                           or entry.get("reason") or "").strip()
            referenced_by = str(entry.get("referenced_by") or entry.get("source_cve")
                                or default_source).strip()
        else:
            return
        match = _CVE_ID_RE.search(str(cve_id or ""))
        if not match:
            return
        cid = match.group(0).upper()
        if cid in known or cid in seen or (source and cid == source):
            return
        seen.add(cid)
        out.append({
            "cve_id": cid,
            "referenced_by": str(referenced_by or "").upper(),
            "evidence": " ".join(evidence.split())[:300],
        })

    if isinstance(raw, list):
        for item in raw:
            add(item, source)
    elif isinstance(raw, dict):
        for key, value in raw.items():
            if isinstance(value, dict):
                add({"cve_id": key, **value}, source)
            else:
                add({"cve_id": key, "evidence": str(value or "")}, source)
    return out


def queue_add_cves(state: dict, raw, source_cve: str = "") -> list[dict]:
    """افزودن CVEهای ارجاع‌شده به صف ابزار add_cve (با حذف تکراری‌ها)."""
    existing = {str(cve_id).upper() for cve_id in (state.get("hits_by_cve") or {})}
    existing |= {str(cve_id).upper() for cve_id in (state.get("decisions") or {})}
    pending = state.setdefault("pending_add_cves", [])
    pending_ids = {str(item.get("cve_id") or "").upper()
                   for item in pending if isinstance(item, dict)}
    queued: list[dict] = []
    for entry in normalize_add_cves(raw, existing_ids=existing, source_cve=source_cve):
        cve_id = entry["cve_id"]
        if cve_id in pending_ids:
            continue
        pending.append(entry)
        pending_ids.add(cve_id)
        queued.append(entry)
    return queued


def normalize_extract_versions(raw, existing_ids=None) -> list[dict]:
    """یکسان‌سازی درخواست استخراج بازه نسخه از توضیحات (لیست رشته/دیکشنری یا نگاشت)."""
    known = {str(item).strip().upper() for item in (existing_ids or []) if str(item).strip()}
    out: list[dict] = []
    seen: set[str] = set()

    def add(entry) -> None:
        if isinstance(entry, str):
            cve_id, reason = entry, ""
        elif isinstance(entry, dict):
            cve_id = str(entry.get("cve_id") or entry.get("cve") or "").strip()
            reason = str(entry.get("reason") or entry.get("why")
                         or entry.get("evidence") or "").strip()
        else:
            return
        match = _CVE_ID_RE.search(str(cve_id or ""))
        if not match:
            return
        cid = match.group(0).upper()
        if cid in known or cid in seen:
            return
        seen.add(cid)
        out.append({"cve_id": cid, "reason": " ".join(reason.split())[:240]})

    if isinstance(raw, list):
        for item in raw:
            add(item)
    elif isinstance(raw, dict):
        for key, value in raw.items():
            if isinstance(value, dict):
                add({"cve_id": key, **value})
            else:
                add({"cve_id": key, "reason": str(value or "")})
    return out


def queue_extract_versions(state: dict, raw) -> list[dict]:
    """افزودن درخواست استخراج بازه نسخه به صف ابزار extract_version."""
    existing_list = state.setdefault("extracted_versions", [])
    existing = {str(item.get("cve_id") or "").upper()
                for item in existing_list if isinstance(item, dict)}
    existing |= {str(cve_id).upper()
                 for cve_id, hit in (state.get("hits_by_cve") or {}).items()
                 if getattr(hit, "extracted_version", None)}
    pending = state.setdefault("pending_extract_versions", [])
    pending_ids = {str(item.get("cve_id") or "").upper()
                   for item in pending if isinstance(item, dict)}
    queued: list[dict] = []
    for entry in normalize_extract_versions(raw, existing_ids=existing | pending_ids):
        pending.append(entry)
        pending_ids.add(entry["cve_id"])
        queued.append(entry)
    return queued


_VERSION_TOKEN_RE = re.compile(r"^[vV]?\d[A-Za-z0-9._+\-~:]*$")


def normalize_extracted_ranges(raw_ranges) -> list[dict]:
    """اعتبارسنجی و یکسان‌سازی بازه‌های استخراج‌شده از متن (حداکثر ۱۰ بازه)."""
    out: list[dict] = []
    seen: set[tuple] = set()
    for item in raw_ranges or []:
        if not isinstance(item, dict):
            continue
        start = str(item.get("start") or item.get("version_start") or "").strip()
        end = str(item.get("end") or item.get("version_end") or "").strip()
        if not start and not end:
            continue
        if start and not _VERSION_TOKEN_RE.match(start):
            continue
        if end and not _VERSION_TOKEN_RE.match(end):
            continue
        start_inc = item.get("start_inclusive", item.get("version_start_inclusive", True))
        end_inc = item.get("end_inclusive", item.get("version_end_inclusive", True))
        key = (start or None, bool(start_inc) if start else None,
               end or None, bool(end_inc) if end else None)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "version_start": start or None,
            "version_start_inclusive": bool(start_inc) if start else None,
            "version_end": end or None,
            "version_end_inclusive": bool(end_inc) if end else None,
        })
        if len(out) >= 10:
            break
    return out


def _description_texts(hit: search.CveHit) -> list[tuple[str, str]]:
    """همه متن‌های توضیحات یک رکورد به‌همراه نام منبع (برای تطبیق نقل‌قول)."""
    texts: list[tuple[str, str]] = []
    description = str(getattr(hit, "description", "") or "")
    if description:
        texts.append((str(getattr(hit, "source_name", "") or "توضیح اصلی"), description))
    for entry in (getattr(hit, "sources", None) or []):
        if not isinstance(entry, dict):
            continue
        source_desc = str(entry.get("description") or "")
        if not source_desc:
            continue
        name = str(entry.get("source") or "منبع")
        if any(name == existing_name and source_desc == existing_text
               for existing_name, existing_text in texts):
            continue
        texts.append((name, source_desc))
    return texts


def _norm_quote(text: str) -> str:
    return " ".join(str(text or "").replace("«", "").replace("»", "").split()).lower()


def validate_version_quote(hit: search.CveHit, quote: str) -> tuple[str, str] | None:
    """اعتبارسنجی نقل‌قول: باید عیناً (با نرمال‌سازی فاصله/حروف کوچک) در متن رکورد باشد."""
    normalized = _norm_quote(quote)
    if len(normalized) < 8:
        return None
    for name, text in _description_texts(hit):
        if normalized in _norm_quote(text):
            return name, " ".join(str(quote or "").split())
    return None


def parse_extracted_version(hit: search.CveHit, asset: dict, raw) -> dict:
    """اعتبارسنجی خروجی مدل استخراج بازه نسخه از توضیحات.

    خروجی: {"ok": True, verdict, detail, quote, source, ranges, confidence} یا
    {"ok": False, reason} — نقل‌قول باید عیناً در متن رکورد باشد و بازه‌ها با
    مقایسه قطعی نسخه (version_hint) سنجیده می‌شوند.
    """
    if not isinstance(raw, dict):
        return {"ok": False, "reason": "خروجی مدل JSON معتبر نبود"}
    quote = " ".join(str(raw.get("quote") or "").split())
    confidence = str(raw.get("confidence") or "medium").strip().lower()
    found_flag = raw.get("found")
    if (found_flag is False or str(found_flag).strip().lower() in {"false", "0", "no"}
            or not quote):
        return {"ok": False, "reason": "مدل در متن بازه/نقل‌قول روشنی پیدا نکرد"}
    located = validate_version_quote(hit, quote)
    if not located:
        return {"ok": False, "reason": "نقل‌قول ارائه‌شده در توضیحات رکورد پیدا نشد (اعتبارسنجی رد شد)"}
    source_name, clean_quote = located
    ranges = normalize_extracted_ranges(raw.get("ranges"))
    if not ranges:
        return {"ok": False, "reason": "بازه نسخه معتبری استخراج نشد"}
    comparison = version_hint.compare_extracted_ranges(
        version_hint.target_version(asset or {}), ranges)
    if comparison.verdict not in {"in_range", "out_of_range"}:
        return {"ok": False, "reason": comparison.detail}
    if confidence == "low":
        return {"ok": False, "reason": "اطمینان استخراج پایین بود؛ اعمال نشد",
                "low_confidence": True}
    return {
        "ok": True,
        "verdict": comparison.verdict,
        "detail": comparison.detail,
        "quote": clean_quote[:400],
        "source": source_name or str(raw.get("source") or "متن توضیحات"),
        "ranges": ranges,
        "confidence": confidence,
    }


def apply_extracted_version(state: dict, hit: search.CveHit, parsed: dict) -> dict:
    """ثبت حکم استخراج‌شده روی رکورد و به‌روزرسانی تصمیم/پیش‌نیاز نسخه.

    اگر حکم جدید (اعتبارسنجی‌شده از نقل‌قول) با حکم قبلی/منابع تناقض داشته باشد،
    تناقض ثبت و برای بررسی مجدد در ابزار investigate_conflicts باز گذاشته می‌شود.
    """
    cve_id = str(hit.cve_id or "").upper()
    extracted = {
        "verdict": parsed.get("verdict"),
        "detail": parsed.get("detail") or "",
        "quote": parsed.get("quote") or "",
        "source": parsed.get("source") or "",
        "ranges": parsed.get("ranges") or [],
        "confidence": parsed.get("confidence") or "medium",
    }
    hit.extracted_version = extracted
    extracted_list = state.setdefault("extracted_versions", [])
    if isinstance(extracted_list, list):
        extracted_list.append({
            "cve_id": cve_id,
            "verdict": extracted.get("verdict"),
            "quote": extracted.get("quote"),
            "source": extracted.get("source"),
        })
    decision = (state.get("decisions") or {}).get(cve_id)
    if not isinstance(decision, dict):
        return {"changed": False, "decision": None, "rescued": False,
                "message": "تصمیم ثبت‌شده‌ای برای این CVE نبود؛ حکم استخراج‌شده ذخیره شد."}
    prior_decision = str(decision.get("decision") or "")
    prior_hint = str(decision.get("version_hint") or "")
    asset = state.get("asset") or {}
    decision = _apply_version_hint(decision, hit, asset)
    comparison = version_hint.compare(asset, _hit_for_compare(hit))
    decision["version_hint"] = comparison.verdict
    decision["version_hint_detail"] = comparison.detail
    decision["extracted_version"] = extracted
    if prior_hint and prior_hint != comparison.verdict and prior_hint in {
            "in_range", "out_of_range", "distro_fixed"}:
        conflict = {
            "cve": cve_id,
            "field": "version_range",
            "about": f"بازه نسخه آسیب‌پذیر {cve_id}",
            "between": [str(decision.get("basis_source") or hit.basis_source or "منبع مبنا"),
                        str(extracted.get("source") or "متن توضیحات")],
            "explanation": (
                f"حکم قبلی مقایسه نسخه {prior_hint} بود، ولی نقل‌قول معتبر از متن توضیحات "
                f"{comparison.verdict} را نشان می‌دهد: «{extracted.get('quote', '')[:200]}»"),
        }
        conflicts = decision.setdefault("conflicts", [])
        if isinstance(conflicts, list) and not any(
                isinstance(item, dict) and _conflict_key(item) == _conflict_key(conflict)
                for item in conflicts):
            conflicts.append(conflict)
        reviewed = state.get("conflicts_reviewed")
        if isinstance(reviewed, set):
            reviewed.discard(cve_id)
    state["finalized"] = False
    return {
        "changed": (prior_decision != decision.get("decision")
                    or prior_hint != comparison.verdict),
        "decision": decision,
        "comparison": comparison,
        "rescued": (prior_decision == "ruled_out"
                   and decision.get("decision") != "ruled_out"
                   and comparison.verdict == "in_range"),
    }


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
    verdicts_text = "، ".join(
        f"{item.get('source')}={item.get('verdict') or 'بدون حکم'}"
        + (" (مبنا)" if item.get("basis") else "")
        for item in (getattr(hit, "version_verdicts", None) or [])
    ) or "ندارد"
    reference_line = ""
    extracted = getattr(hit, "extracted_version", None) or {}
    extracted_line = ""
    if extracted.get("verdict"):
        extracted_line = (
            f"حکم استخراج اعتبارسنجی‌شده از متن ({extracted.get('source') or 'توضیحات'}): "
            f"{extracted.get('verdict')} — «{str(extracted.get('quote') or '')[:200]}»\n")
    concrete_verdicts = {str(item.get("verdict") or "")
                         for item in (getattr(hit, "version_verdicts", None) or [])
                         if isinstance(item, dict)}
    conflict_verdicts = ("in_range" in concrete_verdicts
                         and "out_of_range" in concrete_verdicts)
    extraction_line = ""
    if (comparison.verdict in {"out_of_range", "unknown", "no_range", "no_version"}
            and (conflict_verdicts
                 or comparison.verdict in {"unknown", "no_range", "no_version"})):
        extraction_line = (
            "⚠ حکم مقایسه نسخه قطعی/همسو نیست"
            + (" (منابع در in_range/out_of_range تناقض دارند)" if conflict_verdicts else "")
            + ": اگر متن توضیحات صریحاً می‌گوید کدام نسخه(ها) آسیب‌پذیرند، این CVE را در "
            "extract_versions بنویس.\n")
    reference_line = ""
    if getattr(hit, "referenced_by", ""):
        reference_line = (f"این CVE از ارجاع در توضیح {hit.referenced_by} اضافه شده است"
                          + (f" (شاهد: {hit.reference_evidence[:160]})"
                             if getattr(hit, "reference_evidence", "") else "") + "\n")
    referenced_text = "، ".join(_referenced_cves(hit)) or "ندارد"
    return (
        f"\n[{index}] {hit.cve_id} | {hit.title}\n"
        f"{reference_line}"
        f"{_render_description(f'توضیح (کامل‌ترین منبع؛ منبع مبنا برای تحلیل: {basis_name})', hit.description)}\n"
        f"{extracted_line}"
        f"{extraction_line}"
        f"CVEهای ارجاع‌شده در متن این رکورد (اگر واقعی و در فهرست نیست، در add_cves بنویس): "
        f"{referenced_text}\n"
        f"مقدارهای مبنا: شدت={hit.severity or 'نامشخص'} | CVSS={hit.cvss_score} | "
        f"KEV(اگر هر منبعی)={hit.kev} | CWE={cwe_text}\n"
        f"نشانه مقایسه قطعی نسخه (بر اساس منبع مبنا): {hint_line} "
        f"(نسخه کاربر: {version or 'نامشخص'} | کیفیت شاهد نسخه: {_version_evidence_text(asset)})\n"
        f"حکم هر منبع درباره نسخه کاربر (به ترتیب اولویت، اولی=منبع مبنا): {verdicts_text}\n"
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
                           hits_by_cve: dict[str, search.CveHit],
                           review_all: bool = False) -> str:
    """ساخت ورودی مدل برای بازبینی CVEها با مشاهده جدید.

    اگر `review_all` درست باشد (ورودی‌های تصمیم عوض شده‌اند)، وضعیت فعلی هر CVE
    می‌تواند confirmed/ruled_out هم باشد و دوباره ارزیابی می‌شود.
    """
    asset = existing.asset
    first_message = existing.history[0] if existing.history else ""
    lines = [
        "پیام اولیه کاربر:",
        first_message,
        "",
        "تحلیل اولیه دارایی:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'} | کیفیت شاهد: {_version_evidence_text(asset)}",
        f"- توزیع: {asset.get('distro') or 'نامشخص'}",
        f"- اطمینان تشخیص: {asset.get('confidence')}",
        "",
        "مشاهده/نتیجه بررسی جدید کاربر (دور فعلی):",
        observation,
        "",
    ]
    if review_all:
        lines.append(
            "ورودی‌های تصمیم در این دور عوض شده‌اند (نسخه/شاهد دارایی تغییر کرد یا "
            "مشاهده با اطلاعات قبلی تناقض دارد)؛ بنابراین وضعیت فعلی همه‌ی CVEهای زیر — "
            "از جمله تأییدشده و ردشده — با اطلاعات به‌روز دوباره ارزیابی می‌شود و ممکن "
            "است تغییر کند:")
    else:
        lines.append("وضعیت فعلی CVEهایی که در این دور باید بازبینی شوند:")
    for index, cve_id in enumerate(cve_ids, start=1):
        decision = existing.decisions.get(cve_id) or {}
        preconditions = "; ".join(
            f"{item.get('text')} [{item.get('status')}]"
            for item in decision.get("preconditions", [])
        ) or "ندارد"
        lines.append(
            f"\n--- {cve_id} ---\n"
            f"تصمیم فعلی: {decision.get('decision') or 'unknown'} | "
            f"دلیل قبلی: {decision.get('reason') or 'ندارد'} | "
            f"پیش‌نیازهای قبلی: {preconditions}"
        )
        hit = hits_by_cve.get(cve_id)
        if hit:
            lines.append(_format_hit_for_model(index, hit, asset))
    return "\n".join(lines)


def _build_followup_synthesis_prompt(existing: session.AnalysisSession, observation: str,
                                     changes: list[dict],
                                     scope_note: str = "") -> str:
    """ساخت ورودی مدل برای جمع‌بندی دور بعد از بازبینی نامشخص‌ها."""
    asset = existing.asset
    first_message = existing.history[0] if existing.history else ""
    lines = [
        "پیام اولیه کاربر:",
        first_message,
        "",
        "دارایی:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'} | کیفیت شاهد: {_version_evidence_text(asset)}",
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
        "توجه: در این دور دامنه‌ی بازبینی از روی مشاهده‌ی جدید انتخاب شد؛ "
        "سایر موارد بدون تغییر ماندند."
        + (f" ({scope_note})" if scope_note else ""),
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
        f"- نسخه: {asset.get('version') or 'نامشخص'} | کیفیت شاهد: {_version_evidence_text(asset)}",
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
        check_bits = []
        for item in decision.get("checks", [])[:4]:
            action = str(item.get("action") or "").strip()
            if not action:
                continue
            bit = action
            targets = _string_list(item.get("for"))
            if targets:
                bit += f" [برای: {targets[0][:100]}]"
            also = _cve_list(item.get("also_resolves"))
            if also:
                bit += f" [هم‌زمان: {'، '.join(also)}]"
            check_bits.append(bit)
        checks = "; ".join(check_bits)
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
        if getattr(hit, "referenced_by", ""):
            decision["referenced_by"] = hit.referenced_by
            decision["reference_evidence"] = getattr(hit, "reference_evidence", "")
        decision["conflicts"] = _merge_conflicts(
            decision.get("conflicts"), getattr(hit, "source_conflicts", []) or [])
        normalized.append(decision)
    return normalized


def _is_weak_version_evidence(asset: dict | None) -> bool:
    """آیا نسخه فقط از شاهد ضعیف (پاورقی/بنر) آمده و قابل تغییر است؟"""
    return str((asset or {}).get("version_evidence") or "").strip().lower() == "weak"


# الگوهای تشخیص تأیید بارگذاری ماژول CGI در مشاهده‌ی کاربر (مثل cgid_module یا «ماژول cgid بارگذاری شده»)
_CGI_MODULE_RE = re.compile(
    r"(?:cgid(?:_module)?|mod_cgi(?:d)?|cgi_module|cgi[\s_-]*module|"
    r"ماژول\s+cgi|ماژول\s+cgid)", re.IGNORECASE)
_CGI_LOADED_RE = re.compile(
    r"(?:بارگذاری(?:\s*شده)?|فعال(?:\s+است)?|loaded|enabled|active|present|"
    r"نصب\s+است|شامل|included)", re.IGNORECASE)


def observation_confirms_cgi(observation: str) -> bool:
    """آیا مشاهده‌ی جدید بارگذاری/فعال بودن ماژول CGI را تأیید می‌کند؟"""
    text = str(observation or "")
    if not text:
        return False
    if _CGI_MODULE_RE.search(text) and _CGI_LOADED_RE.search(text):
        return True
    return bool(re.search(r"\bcgid_module\b", text, re.IGNORECASE))


def apply_observation_rules(decisions: list[dict], observation: str) -> None:
    """اعمال قواعد قطعی مشاهده‌ی جدید روی پیش‌نیازهای تصمیم‌ها (علاوه بر مدل).

    اگر مشاهده صریحاً بگوید ماژول CGI (cgid/mod_cgi) بارگذاری یا فعال است، پیش‌نیاز
    مرتبط با CGI در همه‌ی CVEهای همان دور «تأییدشده» (satisfied) می‌شود. این کار
    تصمیم ruled_out ناشی از پیش‌نیاز ردشده‌ی دیگر را تغییر نمی‌دهد و فقط وضعیت
    پیکربندی را ثبت می‌کند.
    """
    if not observation_confirms_cgi(observation):
        return
    quote = " ".join(str(observation or "").split())[:160]
    for decision in decisions:
        for precondition in decision.get("preconditions") or []:
            text = str(precondition.get("text") or "").lower()
            if "cgi" not in text:
                continue
            precondition["status"] = "satisfied"
            evidence = precondition.get("evidence")
            if isinstance(evidence, str):
                evidence = [evidence]
            if not isinstance(evidence, list):
                evidence = []
            entry = f"observation: «{quote}» — ماژول CGI بارگذاری/فعال است"
            if entry not in evidence:
                evidence.append(entry)
            precondition["evidence"] = evidence


def _apply_version_hint(decision: dict, hit: search.CveHit, asset: dict) -> dict:
    """اعمال نتیجه مقایسه قطعی نسخه (upstream + بک‌پورت توزیع) روی تصمیم مدل.

    قاعده اجباری: نسخه خارج از بازه یا وصله‌شده توسط توزیع همیشه «رد شده» است،
    حتی اگر مدل تصمیم دیگری گرفته باشد (مدل فقط می‌تواند حالت‌های دیگر را تصحیح کند).
    حکم مبنا از «منبع مبنا» (مثلاً مشاوره سازنده) می‌آید؛ اگر نسخه در بازه مبنا باشد
    ولی فقط از پاورقی/بنر (شاهد قابل تغییر) آمده باشد، پیش‌نیاز نسخه نامشخص و
    تصمیم نامشخص می‌ماند و احتمال صدق «متوسط» می‌شود تا از پنل مدیریت تأیید شود.
    """
    comparison = version_hint.compare(asset, _hit_for_compare(hit))
    decision["version_hint"] = comparison.verdict
    decision["version_hint_detail"] = comparison.detail
    decision["version_evidence"] = str((asset or {}).get("version_evidence") or "unknown")
    decision["version_evidence_weak"] = _is_weak_version_evidence(asset)
    decision["version_asset_sig"] = _asset_version_signature(asset)
    _apply_version_precondition(decision, comparison, asset)
    if decision["decision"] == "ruled_out":
        if (comparison.verdict in {"in_range", "unknown"}
                and decision.get("ruled_out_reason_key") == "version_out_of_range"):
            decision["decision"] = "unknown"
            decision["decision_label"] = DECISION_LABELS["unknown"]
            decision["ruled_out_reason_key"] = None
            if comparison.verdict == "in_range":
                decision["reason"] = (
                    f"حکم نسخه قبلاً «خارج از بازه» بود، ولی {comparison.detail}؛ "
                    f"نسخه {asset.get('version') or 'نامشخص'} در بازه آسیب‌پذیر است و "
                    "به‌جای رد قطعی، تصمیم نامشخص شد."
                )
        else:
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
    elif comparison.verdict == "unknown" and comparison.fixed_version:
        # توزیع وصله را در یک بسته قرار داده ولی نسخه بسته نصب‌شده کاربر معلوم نیست
        decision["decision"] = "unknown"
        decision["decision_label"] = DECISION_LABELS["unknown"]
        decision["ruled_out_reason_key"] = None
        tail = ("تا تناقض نسخه‌ی در حال اجرا با بسته‌ی نصب‌شده رفع شود تصمیم «نامشخص» است."
                if "تناقض" in comparison.detail
                else "تا خروجی بسته نصب‌شده بررسی نشود تصمیم «نامشخص» است.")
        decision["reason"] = f"{comparison.detail}؛ {tail}"
        _ensure_distro_package_check(decision, asset, comparison.fixed_version)
        _note_version_contradiction(decision, asset, comparison.fixed_version)
    elif comparison.verdict == "in_range" and _is_weak_version_evidence(asset):
        version = str((asset or {}).get("version") or "").strip() or "نامشخص"
        hint = str((asset or {}).get("version_evidence_hint") or "پاورقی/بنر")
        decision["decision"] = "unknown"
        decision["decision_label"] = DECISION_LABELS["unknown"]
        decision["ruled_out_reason_key"] = None
        basis = str(decision.get("basis_source") or getattr(hit, "basis_source", "") or "").strip()
        previous = str(decision.get("reason") or "").strip()
        decision["reason"] = (
            f"نسخه {version} طبق منبع مبنا ({basis or 'نامشخص'}) در بازه آسیب‌پذیر است "
            f"({comparison.detail})، اما نسخه فقط از {hint} (شاهد قابل تغییر) آمده است؛ "
            "تا تأیید از پنل مدیریت یا خروجی بسته/دستور، پیش‌نیاز نسخه نامشخص و تصمیم نامشخص می‌ماند."
            + (f" — دلیل مدل: {previous}" if previous else "")
        )
        _ensure_version_verification_check(decision, asset)
    return decision


_VERSION_ACTIONS: dict[str, tuple[str, str]] = {
    "confluence": (
        "در پنل مدیریت Confluence به Administration › General Configuration › System Information برو "
        "و مقدار Confluence Version را بگو.",
        "پنل مدیریت Confluence › Administration › General Configuration › System Information "
        "(یا روی سرور: grep -m1 -i \"Confluence Version\" <install>/confluence/WEB-INF/web.xml)",
    ),
    "jira": (
        "در پنل مدیریت Jira به Administration (⚙) › System › System Information برو و مقدار Jira Version را بگو.",
        "پنل مدیریت Jira › Administration (⚙) › System › System Information",
    ),
    "jenkins": (
        "در Jenkins به Manage Jenkins › System Information برو و مقدار jenkins.version را بگو.",
        "Jenkins › Manage Jenkins › System Information "
        "(یا روی سرور: cat $JENKINS_HOME/jenkins.install.InstallUtil.lastExecVersion)",
    ),
    "gitlab": (
        "در مرورگر صفحه Help (?) گیت‌لب را باز کن و شماره نسخه پایین صفحه (GitLab x.y.z) را بگو.",
        "GitLab › Help (?) › پایین صفحه "
        "(یا روی سرور: sudo cat /opt/gitlab/embedded/service/gitlab-rails/VERSION)",
    ),
    "teamcity": (
        "این دستور را اجرا کن و خروجی را بفرست: curl -s http://localhost:8111/app/rest/server",
        "روی سرور TeamCity: curl -s http://localhost:8111/app/rest/server (ویژگی version)",
    ),
    "activemq": (
        "این دستور را اجرا کن و خروجی را بفرست: $ACTIVEMQ_HOME/bin/activemq --version",
        "روی سرور: $ACTIVEMQ_HOME/bin/activemq --version",
    ),
    "tomcat": (
        "این دستور را اجرا کن و خروجی را بفرست: $CATALINA_HOME/bin/version.sh",
        "روی سرور: $CATALINA_HOME/bin/version.sh",
    ),
    "joomla": (
        "در پنل مدیریت Joomla به System › System Information برو و مقدار Joomla Version را بگو.",
        "پنل مدیریت Joomla › System › System Information",
    ),
    "wordpress": (
        "این دستور را اجرا کن و خروجی را بفرست: wp core version",
        "روی سرور وردپرس: wp core version (یا فایل wp-includes/version.php)",
    ),
    "drupal": (
        "در پنل مدیریت Drupal به Reports › Status report برو و مقدار Drupal Version را بگو.",
        "پنل مدیریت Drupal › Reports › Status report",
    ),
    "grafana": (
        "این دستور را اجرا کن و خروجی را بفرست: curl -s http://localhost:3000/api/health",
        "روی سرور: curl -s http://localhost:3000/api/health (فیلد version)",
    ),
    "httpd": (
        "این دستور را اجرا کن و خروجی را بفرست: apache2 -v",
        "روی سرور: apache2 -v (یا httpd -v در RHEL)",
    ),
    "nginx": (
        "این دستور را اجرا کن و خروجی را بفرست: nginx -v",
        "روی سرور: nginx -v",
    ),
    "openssh": (
        "این دستور را اجرا کن و خروجی را بفرست: ssh -V",
        "روی سرور: ssh -V (یا dpkg -l openssh-server)",
    ),
    "fortios": (
        "در CLI فایروال این دستور را اجرا کن و خط Version را بفرست: get system status",
        "CLI فورتی‌گیت: get system status (خط Version)",
    ),
    "netscaler": (
        "در CLI دستور show ns version را اجرا کن و خروجی را بفرست.",
        "CLI نت‌اسکیلر: show ns version",
    ),
    "bigip": (
        "در tmsh دستور show sys version را اجرا کن و خروجی را بفرست.",
        "tmsh روی BIG-IP: show sys version",
    ),
    "panos": (
        "در CLI دستور show system info را اجرا کن و مقدار sw-version را بفرست.",
        "CLI پالوآلتو: show system info (فیلد sw-version)",
    ),
    "ivanti-ics": (
        "در پنل مدیریت appliance به Dashboard برو و شماره نسخه (System Information) را بگو.",
        "پنل مدیریت Ivanti ICS › Dashboard › System Information",
    ),
    "exchange": (
        "در PowerShell سرور این دستور را اجرا کن و خروجی را بفرست: "
        "Get-ExchangeServer | Select Name,AdminDisplayVersion",
        "PowerShell روی سرور Exchange: Get-ExchangeServer | Select Name,AdminDisplayVersion",
    ),
}

# عبارت‌های مصدری که باید به دستور امری تبدیل شوند (فقط برای اطمینان؛ پرامپت امری می‌خواهد)
_MASDAR_OPENERS: list[tuple[str, str]] = [
    ("اجرا کردن", "اجرا کن"),
    ("چک کردن", "چک کن"),
    ("اطمینان از", "اطمینان حاصل کن از"),
    ("مراجعه به", "برو به"),
    ("خواندن", "بخوان"),
    ("بررسی", "بررسی کن"),
    ("مشاهده", "ببین"),
    ("دیدن", "ببین"),
    ("کنترل", "کنترل کن"),
    ("گرفتن", "بگیر"),
    ("یافتن", "پیدا کن"),
    ("اجرای", "اجرا کن"),
    ("ارسال", "بفرست"),
    ("تأیید", "تأیید کن"),
    ("چک", "چک کن"),
]

# نشانه‌های فعل امری در جمله (برای تشخیص متن‌هایی که از قبل امری هستند)
_IMPERATIVE_RE = re.compile(
    r"(^|\s)(کن|کنید|بده|بخوان|بگو|بفرست|برو|باز کن|ببین|بگیر|بپرس|بنویس|اجرا|بذار)(\s|$|،|\.)")


def _imperative_action(action: str) -> str:
    """اگر متن بررسی مصدری/توصیفی بود، آن را به دستور امری خطاب به کاربر تبدیل کن."""
    text = " ".join(str(action or "").split())
    if not text or _IMPERATIVE_RE.search(text):
        return text
    for opener, imperative in _MASDAR_OPENERS:
        if text == opener or text.startswith(opener + " "):
            rest = text[len(opener):].strip()
            return f"{imperative}: {rest}" if rest else imperative
    return text


def _version_check_steps(product_key: str, product: str) -> tuple[str, str]:
    """دستور مستقیم تأیید نسخه بر اساس محصول (برگرفته از SKILL user-actions)."""
    hint = _VERSION_ACTIONS.get(product_key)
    if hint:
        return hint
    name = str(product or "محصول").strip() or "محصول"
    return (
        f"در پنل مدیریت {name} به بخش About یا System Information برو و مقدار Version را بگو؛ "
        "اگر دسترسی نداری، خروجی دستور نسخه بسته/برنامه را بفرست.",
        (f"پنل مدیریت {name} › About/System Information (یا روی سرور: "
         "dpkg -l <package> / rpm -q <package> / <binary> --version)"),
    )


# نام بسته‌های نصبی توزیع برای بررسی نسخه با dpkg (نام منبع با نام بسته فرق دارد)
_DISTRO_BIN_PACKAGES: dict[str, str] = {
    "openssh": "openssh-server",
    "httpd": "apache2",
    "nginx": "nginx",
    "tomcat": "tomcat9",
    "grafana": "grafana",
    "wordpress": "wordpress",
}


def _ensure_distro_package_check(decision: dict, asset: dict | None,
                                 fixed_version: str) -> None:
    """افزودن بررسی غیرمخرب نسخه بسته نصب‌شده توزیع (dpkg/apt) وقتی وصله توزیع هست.

    نسخه بنر (مثل 8.9p1) نسخه بسته توزیع (مثل 1:8.9p1-3ubuntu0.6) را نشان نمی‌دهد؛
    برای تصمیم قطعی باید نسخه بسته نصب‌شده با dpkg/apt بررسی شود.
    """
    checks = decision.setdefault("checks", [])
    for check in checks:
        action = str(check.get("action") or "").lower()
        if "dpkg" in action or "apt policy" in action:
            return
    product_key = str((asset or {}).get("product_key") or "").strip().lower()
    packages = list(version_hint.APT_PKGS.get(product_key) or [])
    package = _DISTRO_BIN_PACKAGES.get(product_key) or (packages[0] if packages else (product_key or "package"))
    codename = str((asset or {}).get("os_codename") or "").strip() or "توزیع"
    version = str((asset or {}).get("version") or "").strip() or "فعلی"
    checks.insert(0, {
        "for": ["تأیید نسخه بسته نصب‌شده توزیع"],
        "category": "version",
        "action": f"این دستور را اجرا کن و خروجی را بفرست: dpkg -l {package}",
        "where": f"روی سرور ({codename}): dpkg -l {package} (یا apt policy {package})",
        "expect_if_true": (
            f"اگر نسخه بسته نصب‌شده کمتر از {fixed_version} بود (حتی اگر بنر {version} را نشان دهد)، "
            "نسخه در بازه آسیب‌پذیر است."
        ),
        "expect_if_false": (
            f"اگر نسخه بسته نصب‌شده {fixed_version} یا بالاتر بود، وصله توزیع اعمال شده و CVE «رد شده» است."
        ),
        "destructive": False,
        "also_resolves": [decision.get("cve_id")] if decision.get("cve_id") else [],
    })


def _ensure_version_verification_check(decision: dict, asset: dict | None) -> None:
    """افزودن بررسی غیرمخرب تأیید نسخه با دستور مستقیم و مخصوص محصول."""
    checks = decision.setdefault("checks", [])
    product_key = str((asset or {}).get("product_key") or "").strip().lower()
    product = str((asset or {}).get("product") or "محصول").strip() or "محصول"
    version = str((asset or {}).get("version") or "").strip() or "نسخه فعلی"
    for check in checks:
        if (check.get("category") == "version"
                or "system information" in str(check.get("action") or "").lower()
                or "پنل مدیریت" in str(check.get("where") or "")):
            return
    action, where = _version_check_steps(product_key, product)
    checks.insert(0, {
        "for": ["تأیید نسخه از منبع معتبر"],
        "category": "version",
        "action": action,
        "where": where,
        "expect_if_true": (
            f"اگر همان نسخه {version} (یا نسخه‌ای در بازه آسیب‌پذیر منبع مبنا) بود، نسخه تأیید "
            "می‌شود و پیش‌نیاز نسخه «تأییدشده» می‌شود."
        ),
        "expect_if_false": (
            "اگر نسخه وصله‌شده (طبق فهرست نسخه‌های وصله‌شده منبع مبنا) یا بالاتر بود، پیش‌نیاز "
            "نسخه رد و CVE «ردشده» می‌شود."
        ),
        "destructive": False,
        "also_resolves": [decision.get("cve_id")] if decision.get("cve_id") else [],
    })


def _ensure_restart_check(decision: dict, asset: dict | None,
                          fixed_version: str) -> None:
    """افزودن بررسی غیرمخرب ری‌استارت سرویس و گرفتن بنر جدید برای رفع تناقض."""
    checks = decision.setdefault("checks", [])
    for check in checks:
        action = str(check.get("action") or "").lower()
        if "restart" in action or "ری‌استارت" in action:
            return
    product_key = str((asset or {}).get("product_key") or "").strip().lower()
    packages = list(version_hint.APT_PKGS.get(product_key) or [])
    package = _DISTRO_BIN_PACKAGES.get(product_key) or (packages[0] if packages else (product_key or "service"))
    service = package.removesuffix("-server") if package.endswith("-server") else package
    running = str((asset or {}).get("running_package_version") or "نامشخص")
    installed = str((asset or {}).get("package_version") or "نامشخص")
    checks.insert(0, {
        "for": ["رفع تناقض نسخه باینری در حال اجرا با بسته نصب‌شده"],
        "category": "version",
        "action": (f"این دستور را اجرا کن و بنر جدید را بفرست: "
                   f"sudo systemctl restart {service} && {service} -V"),
        "where": (f"روی سرور: sudo systemctl restart {service} (یا service {service} restart) "
                  "و سپس بنر سرویس/خروجی نسخه را بگیر"),
        "expect_if_true": (
            f"بعد از ری‌استارت، بنر باید برابر بسته نصب‌شده ({installed}) شود؛ یعنی وصله "
            f"({fixed_version}) واقعاً فعال شده و CVE «ردشده» است."
        ),
        "expect_if_false": (
            f"اگر بنر هنوز {running} (< وصله) ماند، باینری در حال اجرا آسیب‌پذیر است و "
            "باید تصمیم «نامشخص» بماند تا علت (پروسه/بسته دیگر) بررسی شود."
        ),
        "destructive": False,
        "also_resolves": [decision.get("cve_id")] if decision.get("cve_id") else [],
    })


def _note_version_contradiction(decision: dict, asset: dict | None,
                                fixed_version: str) -> None:
    """اگر نسخه باینری در حال اجرا (بنر) با بسته نصب‌شده (dpkg) نخواند، تناقض ثبت کن."""
    running = str((asset or {}).get("running_package_version") or "").strip()
    installed = str((asset or {}).get("package_version") or "").strip()
    if not running or not installed or running == installed:
        return
    cve_id = str(decision.get("cve_id") or "").strip()
    entry: dict = {
        "about": (f"{cve_id} — نسخه‌ی در حال اجرا (بنر) با بسته‌ی نصب‌شده (dpkg) نمی‌خواند"),
        "between": ["profile:banner", "dpkg"],
        "explanation": (
            f"بنر سرویس نسخه‌ی در حال اجرا {running} را نشان می‌دهد ولی بسته‌ی نصب‌شده "
            f"{installed} است (وصله {fixed_version}، یا بالاتر)؛ تا سرویس ری‌استارت نشود "
            "باینری قدیمی در حال اجراست و تصمیم «نامشخص» می‌ماند."
        ),
        "field": "version_range",
    }
    if cve_id:
        entry["cve"] = cve_id
    conflicts = decision.setdefault("conflicts", [])
    _ensure_restart_check(decision, asset, fixed_version)
    if any(str(item.get("about") or "").strip() == entry["about"] for item in conflicts):
        return
    conflicts.append(entry)


def _apply_version_precondition(decision: dict, comparison,
                                asset: dict) -> None:
    """اطمینان از وجود پیش‌نیاز «نسخه» با وضعیت قطعی از مقایسه نسخه.

    وضعیت: in_range=>satisfied | in_range با شاهد ضعیف (پاورقی)=>unknown |
    out_of_range/distro_fixed=>refuted | بقیه=>unknown
    اگر مدل قبلاً پیش‌نیاز نسخه ساخته باشد، وضعیت آن با نتیجه قطعی هم‌راستا می‌شود.
    """
    preconditions = decision.setdefault("preconditions", [])
    version = str((asset or {}).get("version") or "").strip() or "نامشخص"
    verdict = comparison.verdict
    # نامشخصی از نوع «بسته نصبی توزیع معلوم نیست»: برچسب احتمال صدق باید «نامشخص» بماند
    decision["version_backport_unknown"] = bool(
        verdict == "unknown" and getattr(comparison, "fixed_version", None))
    weak = _is_weak_version_evidence(asset)
    if verdict == "in_range" and weak:
        status = "unknown"
        text = (f"نسخه واقعاً {version} است (شاهد: فقط پاورقی/بنر — قابل تغییر؛ "
                "نیاز به تأیید از پنل مدیریت/خروجی بسته)")
    elif verdict == "in_range":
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
    if weak:
        hint = str((asset or {}).get("version_evidence_hint") or "پاورقی/بنر")
        evidence.append(f"version_source:weak ({hint})")

    existing = next(
        (item for item in preconditions if item.get("category") == "version"), None)
    if existing is not None:
        existing["status"] = status
        existing["evidence"] = evidence
        if verdict == "in_range" and weak:
            existing["text"] = text
        elif not str(existing.get("text") or "").strip():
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
        "basis_source": hit.basis_source,
        "version_verdicts": getattr(hit, "version_verdicts", None) or [],
        "extracted_version": getattr(hit, "extracted_version", None) or {},
    }


# --------------------------------------------------------- امتیاز، رتبه و بررسی مشترک
# توزیع‌های لینوکسی مبتنی بر glibc (برای قطعی‌کردن پیش‌نیاز مربوط به glibc)
_GLIBC_DISTRO_MARKERS = (
    "ubuntu", "debian", "rhel", "red hat", "redhat", "centos", "rocky",
    "alma", "fedora", "amazon", "suse", "sles", "oracle",
)


def _asset_version_signature(asset: dict | None) -> tuple:
    """امضای فیلدهای نسخه‌/توزیع دارایی برای تشخیص تغییر آن بین دورها."""
    asset = asset or {}
    return (
        str(asset.get("version") or "").strip(),
        str(asset.get("package_version") or "").strip(),
        str(asset.get("running_package_version") or "").strip(),
        str(asset.get("os_codename") or "").strip(),
        str(asset.get("distro") or "").strip(),
        str(asset.get("version_evidence") or "").strip(),
    )


def _apply_asset_precondition_rules(decision: dict, asset: dict | None) -> None:
    """قطعی‌کردن پیش‌نیازهایی که از خود دارایی معلوم‌اند (مثلاً glibc روی توزیع‌های لینوکسی).

    پیش‌نیاز جدیدی ساخته نمی‌شود؛ فقط وضعیت «نامشخص» پیش‌نیازهای مربوط به glibc با
    توجه به نوع OS دارایی روشن می‌شود (glibc => satisfied، Alpine/musl => refuted).
    """
    asset = asset or {}
    os_text = " ".join(str(asset.get(key) or "")
                       for key in ("os_name", "distro", "os_codename")).lower()
    if not os_text.strip():
        return
    is_musl = "alpine" in os_text
    is_glibc = any(marker in os_text for marker in _GLIBC_DISTRO_MARKERS)
    if not (is_musl or is_glibc):
        return
    label = (str(asset.get("os_name") or asset.get("distro") or "").strip()
             or str(asset.get("os_codename") or "").strip() or "لینوکس")
    for item in decision.get("preconditions") or []:
        if item.get("status") != "unknown":
            continue
        text = str(item.get("text") or "").lower()
        if "glibc" not in text and "gnu libc" not in text:
            continue
        evidence = item.setdefault("evidence", [])
        if is_musl:
            item["status"] = "refuted"
            evidence.append(f"asset: توزیع {label} مبتنی بر musl است (نه glibc)")
        else:
            item["status"] = "satisfied"
            evidence.append(f"asset: توزیع {label} مبتنی بر glibc است (قاعدهٔ قطعی از نوع OS)")


def _finalize_decisions(decisions: dict[str, dict],
                        hits_by_cve: dict[str, search.CveHit],
                        asset: dict,
                        observation: str = "") -> list[dict]:
    """محاسبه احتمال صدق/اثر/ریسک/امتیاز/رتبه و بررسی‌های مشترک (هر دور از نو).

    در هر دور برای همه‌ی تصمیم‌ها (نه فقط نامشخص‌ها) ورودی‌های قطعی از نو اعمال
    می‌شوند: مقایسه‌ی نسخه اگر امضای نسخه‌ی دارایی عوض شده باشد، قواعد قطعی دارایی
    و قواعد قطعی مشاهده‌ی جدید (مستقل از این‌که مدل آن CVE را دیده باشد).
    """
    sig = _asset_version_signature(asset)
    for cve_id, decision in decisions.items():
        hit = hits_by_cve.get(cve_id.upper())
        if hit is not None and decision.get("version_asset_sig") != sig:
            # دارایی بین دورها عوض شده (مثلاً dpkg/بنر/اعلام نسخه‌ی جدید) =>
            # حکم نسخه‌ی منابع و مقایسه را برای همه بازمحاسبه کن (حتی اگر CVE قبلاً
            # تأیید/رد شده بود)
            search.refresh_hit_versions(hit, asset)
            _apply_version_hint(decision, hit, asset)
        _apply_asset_precondition_rules(decision, asset)
        if observation:
            apply_observation_rules([decision], observation)
        _apply_precondition_rules(decision)
        _score_decision(decision, hit)
    _prune_satisfied_checks(decisions)
    _merge_shared_checks(decisions)
    ordered = sorted(decisions.values(), key=_rank_key)
    for index, decision in enumerate(ordered, start=1):
        decision["rank"] = index
    return ordered


def _rank_key(decision: dict):
    """کلید رتبه‌بندی: یافته‌ها (تأیید/نامشخص) اول بر اساس میزان خطر، سپس امتیاز قطعیت."""
    bucket = 0 if decision.get("decision") in {"confirmed", "unknown"} else 1
    return (
        bucket,
        -float(decision.get("risk_score") or 0.0),
        -float(decision.get("score") or 0.0),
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

    if decision.get("decision") == "unknown":
        unresolved = [item for item in relevant if item.get("status") != "satisfied"]
        if (relevant and not unresolved
                and decision.get("version_hint") == "in_range"
                and not decision.get("version_evidence_weak")):
            # همه پیش‌نیازها تأییدشده و نسخه با شاهد قوی در بازه منبع مبنا است
            decision["decision"] = "confirmed"
            decision["decision_label"] = DECISION_LABELS["confirmed"]
            decision["ruled_out_reason_key"] = None
            previous = str(decision.get("reason") or "").strip()
            decision["reason"] = (
                "همه پیش‌نیازهای مرتبط تأییدشده‌اند و نسخه با شاهد قوی در بازه "
                "منبع مبنا است؛ تصمیم «تأیید شده»."
                + (f" — {previous}" if previous else "")
            )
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
    label = _applicability_label(probability)
    if (decision.get("version_backport_unknown")
            and decision.get("decision") not in {"ruled_out", "not_related"}):
        # نسخه‌ی بسته‌ی نصب‌شده توزیع معلوم نیست => احتمال صدق «نامشخص» است نه «کم»
        label = "unknown"
    decision["applicability"] = label
    decision["applicability_label"] = label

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
    """احتمال صدق ۰ تا ۱ طبق DESIGN: پایه(verdict) + تعدیل پیش‌نیازها.

    اگر نسخه فقط از پاورقی/بنر (شاهد ضعیف) آمده باشد، سقف «متوسط» است
    (_WEAK_VERSION_CAP) تا کاربر نسخه را از پنل مدیریت تأیید کند.
    """
    verdict = str(decision.get("version_hint") or "unknown")
    base = APPLICABILITY_BASE.get(verdict, 0.35)
    if decision.get("decision") in {"ruled_out", "not_related"}:
        return 0.0
    weak_version = bool(decision.get("version_evidence_weak"))
    gate_cap = _WEAK_VERSION_CAP if weak_version else _UNKNOWN_GATE_CAP
    statuses = [item.get("status") for item in decision.get("preconditions", [])]
    required = [status for status in statuses if status != "not_applicable"]
    if "refuted" in required:
        base -= _REFUTED_PENALTY
    elif required and all(status == "satisfied" for status in required):
        base += _SATISFIED_BONUS
    elif "unknown" in required:
        base = min(base, gate_cap)
    if decision.get("decision") == "unknown":
        base = min(base, gate_cap)
    return round(max(0.0, min(1.0, base)), 2)


def _applicability_label(probability: float) -> str:
    """برچسب احتمال صدق از عدد: ≥۰٫۷۵ بالا، ≥۰٫۴۵ متوسط، ≥۰٫۱۵ کم، وگرنه نامشخص."""
    for threshold, label in _APPLICABILITY_THRESHOLDS:
        if probability >= threshold:
            return label
    return "unknown"


def _action_key(action: str) -> str:
    """کلید نرمال‌شده متن بررسی (حذف تفاوت‌های فاصله/فرار/نیم‌فاصله)."""
    text = str(action or "").strip().lower().replace("\\|", "|").replace("\u200c", "")
    return " ".join(text.split())


def _prune_satisfied_checks(decisions: dict[str, dict]) -> None:
    """حذف بررسی‌هایی که فقط برای پیش‌نیازهای از قبل satisfied نوشته شده‌اند."""
    for decision in decisions.values():
        preconditions = decision.get("preconditions") or []
        satisfied_texts = [str(item.get("text") or "").strip().lower()
                           for item in preconditions
                           if item.get("status") == "satisfied"]
        version_satisfied = any(
            item.get("category") == "version" and item.get("status") == "satisfied"
            for item in preconditions)
        kept = []
        for check in decision.get("checks") or []:
            targets = [str(entry).strip().lower() for entry in (check.get("for") or [])
                       if str(entry).strip()]
            if targets and all(
                    any(len(target) >= 6 and (target in sat or sat in target)
                        for sat in satisfied_texts)
                    for target in targets):
                continue
            if (version_satisfied
                    and str(check.get("category") or "").strip().lower() == "version"):
                continue
            kept.append(check)
        decision["checks"] = kept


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
    return _action_key(str(check.get("action") or ""))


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
            "action": _imperative_action(action),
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
    # «تمام شد» نتیجهٔ شرط‌هاست، نه پایان کار این دور: تا وقتی برای یافته‌های باقی‌مانده
    # پیش‌نیاز نامشخصی هست، تحلیل ادامه دارد (دور سوم در لایه‌ی صداکننده نهایی می‌شود).
    if status == "final" and _has_unknown_precondition(ordered_results):
        status = "in_progress"
        if stop_reason == "همه دسته‌های CVE بررسی شدند.":
            stop_reason = ("برای یافته‌های باقی‌مانده پیش‌نیاز نامشخص وجود دارد؛ "
                           "تحلیل ادامه دارد.")

    next_checks = _normalize_next_checks(raw.get("next_checks"), ordered_results)
    next_actions = _build_next_actions(raw.get("next_actions"), next_checks)
    return {
        "answer": answer,
        "contradictions": contradictions,
        "changes": _normalize_changes(raw.get("changes")),
        "notes": _normalize_notes(raw.get("notes")),
        "next_checks": next_checks,
        "next_actions": next_actions,
        "status": status,
        "stop_reason": stop_reason,
        "counts": counts,
        "results": ordered_results,
    }


def _has_unknown_precondition(results: list[dict]) -> bool:
    """آیا یافتهٔ باقی‌مانده (تأییدشده/نامشخص) پیش‌نیاز نامشخص دارد؟"""
    for item in results:
        if str(item.get("decision") or "") not in {"confirmed", "unknown"}:
            continue
        for precondition in item.get("preconditions") or []:
            if str(precondition.get("status") or "") == "unknown":
                return True
    return False


def _build_next_actions(raw_actions, next_checks: list[dict]) -> list[str]:
    """فهرست تجمیعی و بدون توضیح کارهایی که کاربر باید انجام دهد (فعل امری)."""
    items: list[str] = []
    seen: set[str] = set()

    def add(text: str) -> None:
        clean = " ".join(_imperative_action(text).split())
        if not clean:
            return
        key = clean.lower()
        if key in seen:
            return
        seen.add(key)
        items.append(clean)

    if isinstance(raw_actions, list):
        for entry in raw_actions:
            if isinstance(entry, dict):
                add(str(entry.get("action") or entry.get("text") or ""))
            elif isinstance(entry, str):
                add(entry)
    for check in next_checks:
        add(str(check.get("action") or ""))
    return items[:12]


def _normalize_next_checks(raw_next, results: list[dict]) -> list[dict]:
    """یکسان‌سازی بررسی‌های پیشنهادی نهایی؛ بررسی‌های مشترک (چند CVE) اول می‌آیند."""
    merged: dict[str, dict] = {}

    def add(entry: dict) -> None:
        action = _imperative_action(str(entry.get("action") or "").strip())
        if not action:
            return
        key = _action_key(action)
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
            new_value = str(entry.get(field) or "").strip()
            if not new_value:
                continue
            current_value = str(current.get(field) or "").strip()
            if not current_value:
                current[field] = new_value
            elif new_value != current_value and new_value not in current_value:
                current[field] = f"{current_value}؛ {new_value}"[:420]

    # اول بررسی‌هایی که خود مدل در جمع‌بندی اولویت داده
    if isinstance(raw_next, list):
        for item in raw_next:
            if isinstance(item, dict):
                add(item)

    # سپس بررسی‌های ثبت‌شده روی نتایج دسته‌ای (ادغام بررسی‌های مشترک)
    for decision in results:
        if decision.get("decision") in {"ruled_out", "not_related"}:
            continue
        preconditions = decision.get("preconditions") or []
        satisfied_texts = [str(item.get("text") or "").strip().lower()
                           for item in preconditions
                           if item.get("status") == "satisfied"]
        version_satisfied = any(
            item.get("category") == "version" and item.get("status") == "satisfied"
            for item in preconditions)
        for check in decision.get("checks", []):
            targets = [str(entry).strip().lower() for entry in (check.get("for") or [])
                       if str(entry).strip()]
            if targets and all(
                    any(len(target) >= 6 and (target in sat or sat in target)
                        for sat in satisfied_texts)
                    for target in targets):
                continue
            if (version_satisfied
                    and str(check.get("category") or "").strip().lower() == "version"):
                continue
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
        "referenced_by": getattr(hit, "referenced_by", ""),
        "reference_evidence": getattr(hit, "reference_evidence", ""),
        "extracted_version": getattr(hit, "extracted_version", None) or {},
    }
