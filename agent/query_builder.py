"""تحلیل اولیه ورودی کاربر: تشخیص محصول/نسخه و ساخت کوئری انگلیسی جستجو."""
from __future__ import annotations

import re

# الگوی شناسه CVE و نسخه در متن خام کاربر
_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_VERSION_PATTERN = re.compile(r"\b\d+(?:\.\d+){1,3}[a-z]?\b", re.IGNORECASE)

# نشانه‌های «شاهد قوی» نسخه: پنل مدیریت/System Information، خروجی بسته/دستور، فایل نسخه،
# هدر پاسخ HTTP خود سرویس (مثل Server: Apache/2.4.49 یا X-Jenkins)
_STRONG_VERSION_MARKERS = (
    "system information", "about", "درباره", "دربارهٔ", "نسخه بسته", "نسخه‌ی بسته",
    "package", "dpkg", "rpm", "apk", "خروجی دستور", "command output",
    "version file", "فایل نسخه", "web-inf", "build number", "admin", "پنل مدیریت",
    "administration", "console", "cli", "لاگ", "log", "manifest",
    "هدر پاسخ", "هدرهای پاسخ", "http header", "server:", "x-powered-by",
    "x-jenkins", "x-hudson",
    # بنر پروتکل SSH (SSH-2.0-OpenSSH_...) نسخه‌ی باینری سرویس در حال اجرا را مثل
    # هدر Server اعلام می‌کند و شاهد قوی است (نه پاورقی/متن قابل ویرایش صفحه)
    "ssh-2.0-openssh", "ssh-2.0-",
)
# نشانه‌های «شاهد ضعیف» نسخه: پاورقی/بنر/متن صفحه‌ی ورود — قابل تغییر توسط مدیر یا مهاجم
_WEAK_VERSION_MARKERS = (
    "پاورقی", "footer", "banner", "بنر", "صفحه‌ی ورود", "صفحه ورود",
    "login page", "powered by",
)


def detect_version_evidence(text: str) -> tuple[str, str]:
    """کیفیت شاهد نسخه در متن کاربر: «weak» (پاورقی/بنر)، «strong» یا «unknown».

    نسخه‌ای که از هدر پاسخ خود سرویس (Server/X-Jenkins/...) آمده شاهد قوی است و
    پیش‌نیاز نسخه را تأیید می‌کند. پاورقی/بنر/صفحه‌ی ورود قابل تغییر است؛ اگر نسخه
    فقط از آن‌ها آمده باشد، پیش‌نیاز نسخه «نامشخص» می‌ماند و احتمال صدق «متوسط»
    می‌شود تا کاربر آن را از پنل مدیریت/خروجی بسته تأیید کند.
    """
    low = str(text or "").lower()
    for marker in _STRONG_VERSION_MARKERS:
        if marker in low:
            return "strong", marker
    for marker in _WEAK_VERSION_MARKERS:
        if marker in low:
            return "weak", marker
    return "unknown", ""


def normalize_asset(raw: dict, user_message: str) -> dict:
    """یکسان‌سازی خروجی تحلیل اولیه مدل + مقدار جایگزین از متن خام."""
    product = _clean_text(raw.get("product"))
    version = _clean_text(raw.get("version")) or _first_match(_VERSION_PATTERN, user_message)
    distro = _clean_text(raw.get("distro"))
    keywords = _clean_keywords(raw.get("keywords"))
    cve_ids = _clean_cve_ids(raw.get("cve_ids")) or _extract_cve_ids(user_message)
    search_query = _clean_text(raw.get("search_query")) or _fallback_query(
        product, version, keywords, user_message)
    confidence = _to_confidence(raw.get("confidence"), bool(product or version))
    evidence, hint = detect_version_evidence(user_message)

    return {
        "input_text": user_message,
        "product": product,
        "version": version,
        "distro": distro,
        "confidence": confidence,
        "search_query": search_query,
        "keywords": keywords,
        "cve_ids": cve_ids,
        "version_evidence": evidence,
        "version_evidence_hint": hint,
    }


def _clean_text(value) -> str:
    """تبدیل مقدار به رشته تمیز؛ null/خالی -> رشته خالی."""
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text.lower() in {"null", "none", "نامشخص"} else text


def _clean_keywords(value) -> list[str]:
    """فهرست کلیدواژه‌های رشته‌ای و بدون تکرار."""
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if str(item).strip()]


def _clean_cve_ids(value) -> list[str]:
    """فهرست شناسه‌های CVE معتبر و یکتا."""
    if not isinstance(value, list):
        return []
    found = set()
    for item in value:
        for match in _CVE_PATTERN.findall(str(item)):
            found.add(match.upper())
    return sorted(found)


def _extract_cve_ids(text: str) -> list[str]:
    """پیدا کردن شناسه‌های CVE در متن خام."""
    return sorted({match.upper() for match in _CVE_PATTERN.findall(text)})


def _first_match(pattern: re.Pattern, text: str) -> str:
    """اولین تطابق الگو در متن یا رشته خالی."""
    match = pattern.search(text)
    return match.group(0) if match else ""


def _fallback_query(product: str, version: str, keywords: list[str], user_message: str) -> str:
    """ساخت کوئری جستجوی ساده وقتی مدل search_query نداده است."""
    parts = [product, version, *keywords]
    query = " ".join(part for part in parts if part).strip()
    return query or user_message


def _to_confidence(value, has_asset: bool) -> float:
    """تبدیل اطمینان مدل به عدد ۰ تا ۱؛ مقدار پیش‌فرض اگر نامعتبر بود."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.4 if has_asset else 0.1
    return max(0.0, min(1.0, number))
