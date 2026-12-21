"""مقایسه قطعی نسخه کاربر با بازه‌های آسیب‌پذیر یک رکورد CVE.

نتیجه این مقایسه به مدل و کد کمک می‌کند تا CVEهای خارج از بازه را سریع رد کند.
مقادیر بازگشتی: no_version | no_range | in_range | out_of_range | uncertain
"""
from __future__ import annotations

import re

from src.versions import vercmp

# نسخه‌های بی‌معنی/جایگزین که نباید مبنای مقایسه باشند
_JUNK_VERSIONS = {"0", "-", "", "n/a", "all", "*", "?"}


def version_hint(version: str | None, product_key: str, affected_ranges: list[dict]) -> str:
    """نتیجه مقایسه نسخه کاربر با بازه‌های آسیب‌پذیر مرتبط با محصول."""
    if not version:
        return "no_version"

    owned = [r for r in affected_ranges if _owned_by_product(product_key, r)]
    usable = [r for r in owned if _usable(r) and not _is_junk_singleton(r)]
    if not usable:
        if any(r.get("match_all") for r in owned):
            return "uncertain"
        return "no_range"

    if any(_contains(r, version) for r in usable):
        return "in_range"

    # رکورد مدعی «همه نسخه‌ها» است => خارج از بازه قطعی نیست
    if any(r.get("match_all") and str(r.get("confidence")) != "low" for r in owned):
        return "uncertain"
    return "out_of_range"


def _owned_by_product(product_key: str, item: dict) -> bool:
    """آیا این بازه به محصول نقطه‌یابی‌شده تعلق دارد (نه محصولات دیگر رکورد)؟"""
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", product_key.lower()) if tok]
    cpe = str(item.get("cpe_product") or "").lower()
    if cpe:
        return any(tok in cpe or cpe in tok for tok in tokens)
    package = str(item.get("package") or "").lower()
    if package:
        return any(tok in package for tok in tokens)
    return True


def _usable(item: dict) -> bool:
    """بازه فقط وقتی قابل استفاده است که ابتدا یا انتهای نسخه داشته باشد."""
    return bool(item.get("version_start") or item.get("version_end"))


def _is_junk_singleton(item: dict) -> bool:
    """بازه تک‌نقطه‌ای بی‌معنی مثل 0..0 را نامعتبر می‌داند."""
    start = item.get("version_start")
    end = item.get("version_end")
    return start is not None and start == end and str(start).lower() in _JUNK_VERSIONS


def _contains(item: dict, version: str) -> bool:
    """بررسی قرارگیری نسخه در بازه با احترام به inclusive/exclusive."""
    start = item.get("version_start")
    end = item.get("version_end")
    if start is not None:
        compare = vercmp(version, str(start))
        if compare < 0 or (compare == 0 and not item.get("version_start_inclusive", True)):
            return False
    if end is not None:
        compare = vercmp(version, str(end))
        if compare > 0 or (compare == 0 and not item.get("version_end_inclusive", True)):
            return False
    return start is not None or end is not None
