"""مقایسه قطعی نسخه کاربر با یک رکورد CVE (لایه ۱ معماری امتیازدهی).

ترتیب تصمیم:
۱) بازه‌های آسیب‌پذیر upstream (فقط بازه‌های متعلق به همان محصول/کامپوننت)
۲) Backport توزیع (Ubuntu): ردیف‌های `unaffected` و `fixed` با platform کدنام

نتیجه مقایسه: no_version | no_range | in_range | out_of_range | distro_fixed | unknown
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from core.versions import dpkg_vercmp, parse_version_string, vercmp

# توکن‌های محصول از موتور matching موجود (فقط خواندن ثابت‌ها، بدون تغییر)
try:  # pragma: no cover - در صورت نبودن وابستگی، به مقایسه متنی برمی‌گردیم
    from core.kbmatch import APT_PKGS, CPE_TOKENS, PKG_TOKENS
except Exception:  # noqa: BLE001
    APT_PKGS, CPE_TOKENS, PKG_TOKENS = {}, {}, {}

# نگاشت نسخه Ubuntu به کدنام توزیع
_UBUNTU_CODENAMES = {
    "18.04": "bionic", "20.04": "focal", "22.04": "jammy", "22.10": "kinetic",
    "23.04": "lunar", "23.10": "mantic", "24.04": "noble", "24.10": "oracular",
    "25.04": "plucky", "25.10": "questing",
}
_UBUNTU_RE = re.compile(r"ubuntu\s*(\d{2}\.\d{2})", re.IGNORECASE)

# نسخه‌های بی‌معنی/جایگزین که نباید مبنای مقایسه باشند
_JUNK_VERSIONS = {"0", "-", "", "n/a", "all", "*", "?"}

# قالب «خط اصلی-بیلد» (مثل 13.1-49.15) و شماره‌ی خالی (مثل 49.15)
_RANGE_PREFIX_RE = re.compile(r"^(\d+(?:\.\d+)+)-(.+)$")
_BARE_NUMBER_RE = re.compile(r"^\d+(?:\.\d+)*$")


# حکمهای قطعی که میتوانند مبنای تصمیم باشند
_CONCRETE_VERDICTS = {"in_range", "out_of_range", "distro_fixed"}


@dataclass(frozen=True)
class VersionComparison:
    """نتیجه مقایسه قطعی نسخه با یک رکورد CVE."""

    verdict: str
    detail: str
    fixed_version: str | None = None


# منابعی که حکم نسخه‌شان فقط برای همان توزیع معتبر است (مشاوره SUSE برای Ubuntu بی‌ربط است)
_SOURCE_OS_FAMILIES: dict[str, set[str]] = {
    "suse_security": {"suse"},
    "redhat_security": {"rhel"},
    "almalinux_errata": {"alma"},
    "amazon_linux": {"amazon"},
    "alpine_secdb": {"alpine"},
    "ubuntu_tracker": {"ubuntu"},
    "debian_tracker": {"debian"},
    "oracle_linux": {"oracle"},
}


def _asset_os_family(asset: dict | None) -> str:
    """خانوادهٔ توزیع دارایی (ubuntu/debian/rhel/alma/amazon/alpine/suse/oracle) یا رشته خالی."""
    asset = asset or {}
    code = str(asset.get("os_codename") or "").strip().lower()
    text = " ".join(str(asset.get(key) or "")
                     for key in ("os_name", "distro", "os_codename")).lower()
    if code in _UBUNTU_CODENAMES.values() or "ubuntu" in text:
        return "ubuntu"
    if "debian" in text:
        return "debian"
    if "alma" in text:
        return "alma"
    if any(key in text for key in ("rhel", "red hat", "redhat", "centos", "rocky", "fedora")):
        return "rhel"
    if "amazon" in text:
        return "amazon"
    if "alpine" in text:
        return "alpine"
    if "suse" in text or "sles" in text:
        return "suse"
    if "oracle" in text:
        return "oracle"
    return ""


def _basis_verdict(verdicts: list[dict] | None,
                   asset: dict | None = None) -> tuple[str, str, str] | None:
    """انتخاب حکم مبنا از میان حکم‌های منابع (به ترتیب اولویت: منبع مبنا اول).

    حکم مشاوره‌های وابسته به توزیع (SUSE/RedHat/Ubuntu/...) فقط وقتی پذیرفته می‌شود
    که توزیع دارایی همان خانواده باشد؛ اگر توزیع دارایی نامعلوم باشد، فیلتری
    انجام نمی‌شود. خروجی: (نام منبع، حکم، توضیح) یا None اگر هیچ منبعی حکم قطعی نداشت.
    """
    family = _asset_os_family(asset)
    for item in verdicts or []:
        if not isinstance(item, dict):
            continue
        verdict = str(item.get("verdict") or "")
        if verdict not in _CONCRETE_VERDICTS:
            continue
        source = str(item.get("source") or "")
        allowed = _SOURCE_OS_FAMILIES.get(source)
        if family and allowed and family not in allowed:
            continue
        return (source, verdict, str(item.get("detail") or ""))
    return None


def compare(asset: dict, hit: dict) -> VersionComparison:
    """مقایسه قطعی نسخه/بسته کاربر با رکورد CVE (upstream + backport توزیع).

    اگر حکمهای هر منبع (`version_verdicts` به ترتیب اولویت) در دسترس باشد، اول
    حکم «منبع مبنا» ملاک است (و در نبود حکم قطعی برای آن، معتبرترین منبع دارای
    حکم قطعی). فقط اگر هیچ منبعی حکم قطعی ندهد، مقایسه روی اجتماع بازهها انجام
    میشود.
    """
    asset_key = str(asset.get("product_key") or "").strip()
    if not asset_key or asset_key.lower() == "unknown":
        asset_key = str(hit.get("product_key") or "").strip()
    product_key = asset_key
    version = _target_version(asset)
    chosen = _basis_verdict(hit.get("version_verdicts") or [], asset)
    if chosen is not None:
        source, verdict, detail = chosen
        basis = str(hit.get("basis_source") or "").strip()
        if source and source == basis:
            text = detail or f"حکم منبع مبنا ({source}): {verdict}"
        else:
            text = f"معتبرترین منبع دارای حکم ({source}): {detail or verdict}"
        upstream = VersionComparison(verdict, text)
    else:
        upstream = _upstream_verdict(version, product_key, hit.get("affected_ranges") or [])
    extracted = hit.get("extracted_version") or {}
    extracted_verdict = str(extracted.get("verdict") or "")
    if extracted_verdict in _CONCRETE_VERDICTS and _extracted_should_override(
            upstream.verdict, hit.get("version_verdicts") or [], extracted_verdict):
        quote = str(extracted.get("quote") or "").strip()
        source = str(extracted.get("source") or "متن توضیحات").strip()
        upstream = VersionComparison(
            extracted_verdict,
            f"استخراج اعتبارسنجی‌شده از متن ({source}): «{quote[:180]}» — حکم نسخه با "
            "توضیحات رکورد اصلاح شد")
    distro = _distro_verdict(asset, product_key, hit, upstream)
    return distro or upstream


def _extracted_should_override(upstream_verdict: str, verdicts: list[dict],
                               extracted_verdict: str) -> bool:
    """آیا حکم قطعی استخراج‌شده از متن باید جای حکم پارسر را بگیرد؟

    - in_range اگر پارسر out_of_range/unknown/no_range داده یا منابع تناقض دارند؛
    - out_of_range فقط وقتی پارسر حکم قطعی نداشته (unknown/no_range) و تناقضی هم نیست.
    """
    concrete = {str(item.get("verdict") or "")
                for item in verdicts if isinstance(item, dict)}
    concrete &= _CONCRETE_VERDICTS
    conflict = "in_range" in concrete and "out_of_range" in concrete
    if extracted_verdict == "in_range":
        return (upstream_verdict in {"out_of_range", "unknown", "no_range", "no_version"}
                or conflict)
    if extracted_verdict == "out_of_range":
        return upstream_verdict in {"unknown", "no_range"} and not conflict
    return False


def compare_extracted_ranges(version: str,
                             ranges: list[dict]) -> VersionComparison:
    """مقایسه قطعی نسخه با بازه‌های استخراج‌شده از توضیحات (بعد از اعتبارسنجی نقل‌قول)."""
    if not version:
        return VersionComparison("no_version", "نسخه کاربر مشخص نیست")
    if not ranges:
        return VersionComparison("unknown", "بازهٔ معتبری از متن استخراج نشد")
    for item in ranges:
        if _contains(item, version):
            return VersionComparison(
                "in_range",
                f"نسخه {version} در بازهٔ استخراج‌شده {_range_text(item)} است")
    texts = "؛ ".join(_range_text(item) for item in ranges[:4])
    return VersionComparison(
        "out_of_range",
        f"نسخه {version} خارج از بازه‌های استخراج‌شده از متن است ({texts})")


def version_hint(version: str | None, product_key: str, affected_ranges: list[dict]) -> str:
    """رابط قدیمی: فقط مقایسه upstream (بدون توزیع) — رشته verdict."""
    return _upstream_verdict(version or "", product_key, affected_ranges).verdict


# ------------------------------------------------------------------ upstream
def _upstream_verdict(version: str, product_key: str,
                      affected_ranges: list[dict]) -> VersionComparison:
    """نتیجه قرارگیری نسخه در بازه‌های آسیب‌پذیر upstream."""
    if not version:
        return VersionComparison("no_version", "نسخه کاربر مشخص نیست")

    owned = [item for item in affected_ranges if _owned_by_product(product_key, item)]
    usable = [item for item in owned if _usable(item) and not _is_junk_singleton(item)]
    if not usable:
        if any(item.get("match_all") for item in owned):
            return VersionComparison("unknown", "بازه نسخه مشخص نیست (match_all)")
        return VersionComparison("no_range", "بازه نسخه‌ای برای این محصول ثبت نشده است")

    for item in usable:
        if _contains(item, version):
            return VersionComparison("in_range", f"نسخه {version} در بازه {_range_text(item)} است")

    # رکورد مدعی «همه نسخه‌ها» است => خارج از بازه قطعی نیست
    if any(item.get("match_all") and str(item.get("confidence")) != "low" for item in owned):
        return VersionComparison("unknown", "بازه دقیق وجود ندارد؛ منبع مدعی همه نسخه‌هاست")
    return VersionComparison("out_of_range", f"نسخه {version} خارج از همه بازه‌های این محصول است")


# -------------------------------------------------------------------- distro
def _distro_verdict(asset: dict, product_key: str, hit: dict,
                    upstream: VersionComparison) -> VersionComparison | None:
    """اعمال Backport توزیع Ubuntu روی نتیجه upstream.

    ترتیب (مطابق منطق قدیمی `src/kbmatch.distro_verdict`): اول ردیف‌های `fixed`
    همان کدنیم؛ اگر نسخه وصله‌ی backport وجود دارد و نسخه بسته نصب‌شده معلوم نیست
    یا کمتر است، هرگز `distro_fixed` نمی‌دهیم (فقط با نسخه بسته معلوم ≥ وصله).
    ردیف‌های `unaffected` فقط وقتی ملاک می‌شوند که هیچ ردیف `fixed` برای آن کدنیم نباشد.
    """
    codename = _codename(asset)
    if not codename:
        return None

    fixed_rows = [
        row for row in (hit.get("fixed") or [])
        if str(row.get("platform") or "").lower() == codename
        and _pkg_matches(row.get("package"), product_key)
    ]
    fixed_version = str(fixed_rows[-1].get("version") or "").strip() if fixed_rows else ""
    package_version = str(asset.get("package_version") or "").strip()
    running_version = str(asset.get("running_package_version") or "").strip()
    # بنر سرویس epoch بسته (مثل 1:) را نشان نمی‌دهد؛ اگر مرجع epoch دارد، آن را می‌افزاییم
    package_version = _inherit_epoch(package_version, fixed_version)
    running_version = _inherit_epoch(running_version, fixed_version)

    if fixed_rows:
        if not fixed_version:
            return VersionComparison("unknown", f"Ubuntu {codename}: ردیف وصله بدون نسخه ثبت شده")
        if not package_version and running_version:
            # نسخه بسته نصب‌شده معلوم نیست؛ فقط بنر (باینری در حال اجرا) داریم
            package_version = running_version
        if not package_version:
            # نسخه بسته مشخص نیست؛ عدد نسخه upstream به‌تنهایی نمی‌تواند وصله‌شدن را ثابت کند
            return VersionComparison(
                "unknown",
                f"Ubuntu {codename} وصله را در بسته {fixed_version} قرار داده؛ نسخه بسته نصب‌شده نامشخص است",
                fixed_version,
            )
        try:
            compare_result = dpkg_vercmp(package_version, fixed_version)
        except Exception:  # noqa: BLE001 - مقایسه ناموفق => نامشخص
            return VersionComparison(
                "unknown", f"مقایسه نسخه بسته {package_version} با {fixed_version} ممکن نشد",
                fixed_version)
        if compare_result >= 0:
            # تناقض: بسته‌ی نصب‌شده وصله شده ولی بنر/باینری در حال اجرا قدیمی است
            if running_version:
                try:
                    running_cmp = dpkg_vercmp(running_version, fixed_version)
                except Exception:  # noqa: BLE001 - مقایسه ناموفق => بی‌اثر
                    running_cmp = compare_result
                if running_cmp < 0:
                    return VersionComparison(
                        "unknown",
                        f"بسته نصب‌شده {package_version} >= وصله Ubuntu {codename} "
                        f"({fixed_version}) ولی باینری در حال اجرا (بنر) {running_version} < وصله "
                        "است؛ تناقض — احتمالاً سرویس بعد از ارتقا ری‌استارت نشده است",
                        fixed_version,
                    )
            return VersionComparison(
                "distro_fixed",
                f"بسته نصب‌شده {package_version} >= وصله Ubuntu {codename} ({fixed_version})",
                fixed_version,
            )
        return VersionComparison(
            "in_range",
            f"بسته نصب‌شده {package_version} < وصله Ubuntu {codename} ({fixed_version})",
            fixed_version,
        )

    unaffected = [
        item for item in (hit.get("unaffected_ranges") or [])
        if str(item.get("platform") or "").lower() == codename
        and _pkg_matches(item.get("package"), product_key)
    ]
    if unaffected:
        return VersionComparison(
            "distro_fixed", f"Ubuntu tracker: این CVE روی {codename} موثر نیست")
    return None


def _inherit_epoch(version: str, reference: str) -> str:
    """اگر نسخه epoch ندارد و مرجع (وصله توزیع) epoch دارد، همان epoch را اضافه می‌کند.

    بنر سرویس و بعضی خروجی‌ها epoch بسته (مثل ``1:``) را نشان نمی‌دهند؛ بدون این
    اصلاح، مقایسه‌ی dpkg همیشه «قدیمی‌تر» می‌شد حتی وقتی ریویژن وصله شده است.
    """
    version = str(version or "").strip()
    reference = str(reference or "").strip()
    if not version or ":" in version or ":" not in reference:
        return version
    return reference.split(":", 1)[0] + ":" + version


def _codename(asset: dict) -> str:
    """کدنام Ubuntu را از فیلدهای دارایی استخراج می‌کند (رشته خالی = نامعلوم)."""
    code = str(asset.get("os_codename") or "").strip().lower()
    if code:
        return code
    text = f"{asset.get('os_name') or ''} {asset.get('distro') or ''}"
    match = _UBUNTU_RE.search(text)
    if match:
        return _UBUNTU_CODENAMES.get(match.group(1), "")
    return ""


# ------------------------------------------------------------------- helpers
def target_version(asset: dict) -> str:
    """رابط عمومی: نسخه هدف برای مقایسه (upstream یا استخراج از نسخه بسته)."""
    return _target_version(asset)


def _target_version(asset: dict) -> str:
    """نسخه هدف: نسخه upstream، یا استخراج upstream از نسخه بسته توزیع."""
    version = str(asset.get("version") or "").strip()
    if version:
        return version
    package_version = str(asset.get("package_version") or "").strip()
    if package_version:
        upstream, _ = parse_version_string(package_version)
        return upstream.strip()
    return ""


def owns_range(product_key: str, item: dict) -> bool:
    """رابط عمومی: آیا این بازه به محصول مشخص‌شده تعلق دارد؟"""
    return _owned_by_product(product_key, item)


def _owned_by_product(product_key: str, item: dict) -> bool:
    """آیا این بازه به محصول نقطه‌یابی‌شده تعلق دارد (نه محصولات دیگر رکورد)؟"""
    cpe = str(item.get("cpe_product") or "").lower()
    if cpe:
        known = CPE_TOKENS.get(product_key)
        if known:
            return cpe in known
        return any(token in cpe or cpe in token for token in _key_tokens(product_key))

    package = str(item.get("package") or "").lower()
    if package:
        known = PKG_TOKENS.get(product_key)
        if known:
            return any(token in package for token in known)
        return any(token in package for token in _key_tokens(product_key))
    return True


def _key_tokens(product_key: str) -> list[str]:
    """تجزیه product_key به توکن‌های ساده برای مقایسه متنی."""
    return [token for token in re.split(r"[^a-z0-9]+", product_key.lower()) if token]


def _pkg_matches(package: str | None, product_key: str) -> bool:
    """آیا نام بسته (بسته منبع توزیع) دقیقاً یکی از بسته‌های شناخته‌شده این محصول است؟

    تطبیق باید دقیق باشد؛ بسته‌های هم‌پیشوند در Ubuntu بسته‌های جداگانه‌اند
    (مثلاً `openssh-ssh1` یا `openssh-gssapi` غیر از `openssh` هستند) و ردیف
    «not-affected» آن‌ها نباید به حساب بسته اصلی محصول گذاشته شود.
    """
    packages = APT_PKGS.get(product_key) or [product_key]
    name = str(package or "").strip().lower()
    if not name:
        return False
    return any(name == str(candidate).strip().lower() for candidate in packages)


def _usable(item: dict) -> bool:
    """بازه فقط وقتی قابل استفاده است که ابتدا یا انتهای نسخه داشته باشد."""
    return bool(item.get("version_start") or item.get("version_end"))


def _is_junk_singleton(item: dict) -> bool:
    """بازه تک‌نقطه‌ای بی‌معنی مثل 0..0 را نامعتبر می‌داند."""
    start = item.get("version_start")
    end = item.get("version_end")
    return start is not None and start == end and str(start).lower() in _JUNK_VERSIONS


def _inherit_range_prefix(start, end, version: str = ""):
    """پیشوند «خط نسخه-» را برای سرِ خالی بازه از سر دیگر/نسخهٔ هدف می‌گیرد.

    بعضی منابع انتهای بازه را بدون خط نسخه ذخیره می‌کنند (مثلاً شروع `13.1` و پایان `49.15`
    برای نسخه‌ی واقعی `13.1-49.15`)؛ مقایسه‌ی لفظی این دو، نسخه را اشتباه «در بازه» می‌بیند.
    """
    s = "" if start is None else str(start).strip()
    e = "" if end is None else str(end).strip()
    if not s or not e:
        return start, end
    vm = _RANGE_PREFIX_RE.match(str(version or "").strip())
    sm = _RANGE_PREFIX_RE.match(s)
    em = _RANGE_PREFIX_RE.match(e)
    if sm and not em and _BARE_NUMBER_RE.match(e):
        end = f"{sm.group(1)}-{e}"
    elif em and not sm and _BARE_NUMBER_RE.match(s):
        start = f"{em.group(1)}-{s}"
    elif vm and not sm and not em and _BARE_NUMBER_RE.match(s) and _BARE_NUMBER_RE.match(e):
        # نسخهٔ هدف «خط-بیلد» است و هر دو سر بازه شمارهٔ خالی‌اند (مثلاً خط 13.0 تا بیلد 92.19)؛
        # انتها باید به همان خط ابتدای بازه تعلق داشته باشد
        end = f"{s}-{e}"
    return start, end


def _contains(item: dict, version: str) -> bool:
    """بررسی قرارگیری نسخه در بازه با احترام به inclusive/exclusive."""
    start = item.get("version_start")
    end = item.get("version_end")
    start, end = _inherit_range_prefix(start, end, version)
    if start is not None:
        compare_result = vercmp(version, str(start))
        if compare_result < 0 or (compare_result == 0 and not item.get("version_start_inclusive", True)):
            return False
    if end is not None:
        compare_result = vercmp(version, str(end))
        if compare_result > 0 or (compare_result == 0 and not item.get("version_end_inclusive", True)):
            return False
    return start is not None or end is not None


def _range_text(item: dict) -> str:
    """نمایش متنی بازه برای دلیل/توضیح."""
    start = item.get("version_start")
    end = item.get("version_end")
    if start is not None and end is not None and start == end:
        return f"= {start}"
    parts = []
    if start is not None:
        parts.append((">=" if item.get("version_start_inclusive", True) else ">") + str(start))
    if end is not None:
        parts.append(("<=" if item.get("version_end_inclusive", True) else "<") + str(end))
    return " ".join(parts) or "?"
