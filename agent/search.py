"""جستجوی هیبریدی (dense + sparse + RRF) در کالکشن Qdrant.

در پایگاه دانش هر point یک رکورد (CVE × منبع) است؛ این ماژول همه رکوردهای
یک CVE را از همه منابع (NVD، cve.org، KEV، GHSA، Ubuntu، vendor، ...) جمع
و در یک `CveHit` واحد ادغام می‌کند تا اطلاعات هیچ منبعی از دست نرود.
"""
from __future__ import annotations

import functools
import json
from dataclasses import dataclass, field

from qdrant_client import QdrantClient, models
from src.versions import vercmp as _vercmp

from kb import qdrant_store

from . import config, version_hint

# سیاست اولویت منابع برای انتخاب «منبع مبنا» (عدد کمتر = معتبرتر):
# ۱) مشاوره رسمی صاحب محصول (vendor_advisory) — برای بازه نسخه محصول خودش مقدم است
# ۲) CNA / CVE Program (identifier_authority) — صادرکننده رکورد CVE
# ۳) پایگاه‌های مشاوره (advisory_database) — GHSA / GitLab
# ۴) NVD (aggregator) — جمع‌کننده و غنی‌کننده رکورد
# ۵) توزیع‌های لینوکس (linux_distribution) — مخصوص backport بسته‌های خودشان
# ۶) CERT و ۷) کاتالوگ بهره‌برداری (CISA KEV — فقط برای ریسک)
_TYPE_AUTHORITY = {
    "vendor_advisory": 0,          # advisory رسمی خود محصول
    "identifier_authority": 1,     # CNA / CVE Program
    "advisory_database": 2,        # GHSA / GitLab
    "aggregator": 3,               # NVD
    "linux_distribution": 4,       # Ubuntu tracker
    "cert": 5,
    "exploitation_catalog": 6,     # CISA KEV
}
_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}

# فیلدهای معنادار بازه‌ها (برای پرامپت/نمایش؛ rule و فیلدهای داخلی حذف می‌شوند)
_RANGE_FIELDS = (
    "version_start", "version_start_inclusive", "version_end",
    "version_end_inclusive", "match_all", "cpe_product", "package",
    "platform", "status", "version", "confidence",
)


@dataclass
class CveHit:
    """یک CVE یکتا با اطلاعات ادغام‌شده از همه منابع موجود در پایگاه دانش."""

    cve_id: str
    title: str
    description: str
    source_name: str
    source_url: str
    severity: str
    cvss_score: float | None
    kev: bool
    product_key: str
    record_id: str
    chunk_id: str
    affected_ranges: list[dict]
    unaffected_ranges: list[dict]
    fixed: list[dict]
    vulnerability_type: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    basis_source: str = ""
    source_conflicts: list[dict] = field(default_factory=list)
    version_verdicts: list[dict] = field(default_factory=list)
    referenced_by: str = ""
    reference_evidence: str = ""
    extracted_version: dict = field(default_factory=dict)
    # نسخه‌ی فشرده‌ی رکوردهای منبع (برای بازمحاسبه‌ی حکم نسخه وقتی نسخه‌ی دارایی
    # در دورهای بعد عوض می‌شود)
    verdict_payloads: list[dict] = field(default_factory=list)


def get_cve(cve_id: str, asset: dict | None = None) -> CveHit | None:
    """گرفتن کامل یک CVE مشخص از پایگاه دانش (همه منابع آن) با احترام به محصول.

    برای ابزار add_cve: CVE ارجاع‌شده در توضیحات یک CVE دیگر از Qdrant خوانده
    و در صورت وجود در پوشه محصول دارایی، همان رکوردها ترجیح داده می‌شوند.
    """
    wanted = str(cve_id or "").strip().upper()
    if not wanted:
        return None
    client = QdrantClient(url=config.QDRANT_URL, timeout=30)
    payloads = _all_payloads_by_cve(client, [wanted]).get(wanted) or []
    if not payloads:
        return None
    asset_key = str((asset or {}).get("product_key") or "").strip().lower()
    if asset_key:
        same = [payload for payload in payloads
                if str(payload.get("product_key") or "").strip().lower() == asset_key]
        if same:
            payloads = same
    return _merge_payloads(wanted, payloads, asset)


def search_cves(query: str, limit: int = config.SEARCH_LIMIT,
                asset: dict | None = None) -> list[CveHit]:
    """جستجوی هیبریدی؛ برای هر CVE همه منابعش جمع و در یک CveHit ادغام می‌شود.

    اگر `asset` داده شود، اختلاف منابع در نتیجه مقایسه نسخه هم برای همین
    دارایی محاسبه و در `source_conflicts` ثبت می‌شود.
    """
    client = QdrantClient(url=config.QDRANT_URL, timeout=30)
    # کمی بیشتر از limit می‌گیریم تا بعد از حذف تکراری‌ها همچنان limit مورد یکتا بماند
    points = qdrant_store.hybrid_search(client, query, limit=limit * 2, pool=limit * 2)

    order: list[str] = []
    groups: dict[str, list[dict]] = {}
    for point in points:
        payload = point.payload or {}
        cve_id = str(payload.get("cve_id") or "").upper()
        if not cve_id:
            continue
        if cve_id not in groups:
            groups[cve_id] = []
            order.append(cve_id)
        groups[cve_id].append(payload)

    candidates = order[:limit]
    # همه رکوردهای همین CVEها (همه منابع) را از Qdrant بگیر تا منبعی جا نیفتد
    for cve_id, extra_payloads in _all_payloads_by_cve(client, candidates).items():
        known = {str(payload.get("record_id") or "") for payload in groups.get(cve_id, [])}
        for payload in extra_payloads:
            record_id = str(payload.get("record_id") or "")
            if record_id in known:
                continue
            known.add(record_id)
            groups.setdefault(cve_id, []).append(payload)

    hits: list[CveHit] = []
    for cve_id in candidates:
        hit = _merge_payloads(cve_id, groups.get(cve_id) or [], asset)
        if hit is not None:
            hits.append(hit)
        if len(hits) >= limit:
            break
    return hits


def _all_payloads_by_cve(client: QdrantClient,
                         cve_ids: list[str]) -> dict[str, list[dict]]:
    """گرفتن payload همه نقاط مربوط به فهرست CVEها (یک اسکرول با فیلتر)."""
    if not cve_ids:
        return {}
    scroll_filter = models.Filter(must=[models.FieldCondition(
        key="cve_id", match=models.MatchAny(any=cve_ids))])
    collection = getattr(
        getattr(qdrant_store, "config", None), "QDRANT_COLLECTION",
        "vulnerabilities_v1")
    found: dict[str, list[dict]] = {}
    offset = None
    for _ in range(50):
        points, offset = client.scroll(
            collection_name=collection, scroll_filter=scroll_filter, limit=256,
            offset=offset, with_payload=True, with_vectors=False)
        for point in points:
            payload = point.payload or {}
            cve_id = str(payload.get("cve_id") or "").upper()
            if cve_id:
                found.setdefault(cve_id, []).append(payload)
        if offset is None:
            break
    return found


def _verdict_payload(payload: dict) -> dict:
    """نسخه‌ی فشرده‌ی یک رکورد منبع: فقط چیزهایی که برای حکم نسخه لازم است."""
    return {
        "source_name": str(payload.get("source_name") or "").strip(),
        "source_type": str(payload.get("source_type") or "").strip(),
        "affected_ranges": payload.get("affected_ranges") or [],
        "unaffected_ranges": payload.get("unaffected_ranges") or [],
        "fixed": payload.get("fixed") or [],
    }


def refresh_hit_versions(hit: CveHit, asset: dict | None) -> CveHit:
    """حکم نسخه‌ی منابع یک CVE را برای نسخه‌ی فعلی دارایی دوباره حساب کن.

    حکم منابع در زمان جستجو برای نسخه‌ی همان دور حساب شده است؛ وقتی کاربر
    نسخه‌ی جدیدی اعلام کند، حکم‌های قدیمی بیمعنا می‌شوند و باید با نسخه‌ی
    فعلی دارایی از نو حساب شوند (وگرنه مقایسه‌ی قطعی جواب قدیمی می‌دهد).
    """
    if hit is None or not asset or not getattr(hit, "verdict_payloads", None):
        return hit
    hit.version_verdicts = _source_version_verdicts(
        hit.verdict_payloads, hit.product_key, asset,
        basis_name=hit.basis_source)
    return hit


def _payload_authority(payload: dict) -> int:
    """رتبه اعتبار یک رکورد بر اساس نوع/نام منبع (۰ = معتبرترین)."""
    source_type = str(payload.get("source_type") or "").strip().lower()
    if source_type in _TYPE_AUTHORITY:
        return _TYPE_AUTHORITY[source_type]
    name = str(payload.get("source_name") or "").strip().lower()
    if any(token in name for token in ("security", "psirt", "releasenotes")):
        return 0
    if name in {"cve_program", "cveorg"}:
        return 1
    if name == "nvd":
        return 3
    if name == "ubuntu_tracker":
        return 4
    if name == "cisa_kev":
        return 6
    return 9


def _is_substantive(payload: dict) -> bool:
    """آیا رکورد آن‌قدر اطلاعات دارد که بتواند منبع مبنا باشد؟"""
    return bool(
        payload.get("affected_ranges") or payload.get("unaffected_ranges")
        or payload.get("fixed") or _cvss_value(payload) is not None
        or len(str(payload.get("description") or "").strip()) >= 60)


def _order_payloads(payloads: list[dict]) -> list[dict]:
    """مرتب‌سازی منابع: اول منابع دارای اطلاعات کافی، سپس بر اساس اعتبار منبع."""
    indexed = list(enumerate(payloads))
    indexed.sort(key=lambda pair: (
        0 if _is_substantive(pair[1]) else 1,
        _payload_authority(pair[1]),
        pair[0],
    ))
    return [payload for _, payload in indexed]


def _merge_payloads(cve_id: str, payloads: list[dict],
                    asset: dict | None = None) -> CveHit | None:
    """ادغام رکوردهای چند منبعِ یک CVE در یک CveHit (بدون حذف اطلاعات منبعی).

    منبع مبنا (معتبرترین منبع دارای اطلاعات) تعیین می‌شود؛ عنوان/توضیح/شدت/CVSS
    بر اساس آن (و در نبود آن، معتبرترین منبع دارای همان فیلد) انتخاب می‌شوند و
    بازه‌ها با برچسب منبع ادغام می‌شوند.
    """
    if not payloads:
        return None
    product_key = str(payloads[0].get("product_key") or "")
    # فقط رکوردهای همان پوشه محصول (یک CVE می‌تواند برای چند محصول رکورد داشته باشد)
    same_product = [
        payload for payload in payloads
        if str(payload.get("product_key") or "") in {product_key, ""}
    ] or payloads

    ordered = _order_payloads(same_product)
    basis = ordered[0]
    basis_name = str(basis.get("source_name") or "").strip() or "knowledge_base"

    longest_description = max(
        (str(payload.get("description") or "").strip() for payload in ordered),
        key=len, default="")
    description = (longest_description or str(basis.get("description") or "").strip())[:1200]

    cvss_payload = _cvss_source_payload(ordered)
    best_cvss = _cvss_value(cvss_payload) if cvss_payload is not None else None
    severity_payload = cvss_payload if (cvss_payload is not None
                                         and str(cvss_payload.get("severity") or "").strip()) else _severity_source_payload(ordered)
    severity = str(severity_payload.get("severity") or "").strip() if severity_payload else ""

    kev = any(
        bool(payload.get("cisa_kev") or payload.get("known_exploited"))
        for payload in ordered)
    basis_cwe = _unique_strings([basis], "cwe")
    basis_types = _unique_strings([basis], "vulnerability_type")

    sources = _build_sources(ordered, product_key, basis=basis, asset=asset)
    version_verdicts = _source_version_verdicts(ordered, product_key, asset,
                                                basis_name=basis_name)
    record_id = str(basis.get("record_id") or "")
    return CveHit(
        cve_id=cve_id,
        title=_best_title(cve_id, ordered, basis),
        description=description,
        source_name=basis_name,
        source_url=str(basis.get("source_url") or ""),
        severity=severity,
        cvss_score=best_cvss,
        kev=kev,
        product_key=product_key,
        record_id=record_id,
        chunk_id=_chunk_id(product_key, record_id),
        affected_ranges=_merge_ranges(ordered, "affected_ranges", product_key),
        unaffected_ranges=_merge_ranges(ordered, "unaffected_ranges", product_key),
        fixed=_merge_ranges(ordered, "fixed", product_key),
        vulnerability_type=basis_types or _unique_strings(ordered, "vulnerability_type"),
        cwe=basis_cwe or _unique_strings(ordered, "cwe"),
        sources=sources,
        basis_source=basis_name,
        source_conflicts=_detect_conflicts(cve_id, ordered, product_key, asset,
                                           version_verdicts=version_verdicts),
        version_verdicts=version_verdicts,
        verdict_payloads=[_verdict_payload(payload) for payload in ordered],
    )


def _chunk_id(product_key: str, record_id: str) -> str:
    """شناسه تکه برای ارجاع در گزارش."""
    return f"{product_key}:{record_id}" if product_key and record_id else record_id


def compact_ranges(ranges: list[dict] | None) -> list[dict]:
    """فقط فیلدهای معنادار بازه‌ها (حذف rule و فیلدهای داخلی)."""
    compact: list[dict] = []
    for item in ranges or []:
        if not isinstance(item, dict):
            continue
        row = {key: item[key] for key in _RANGE_FIELDS if item.get(key) is not None}
        if row:
            compact.append(row)
    return compact


def _cvss_value(payload: dict) -> float | None:
    """مقدار عددی CVSS یک رکورد (یا None)."""
    value = payload.get("cvss_score")
    try:
        if value is not None:
            return float(value)
    except (TypeError, ValueError):
        return None
    return None


def _cvss_source_payload(payloads: list[dict]) -> dict | None:
    """معتبرترین منبعی که CVSS دارد."""
    for payload in payloads:
        if _cvss_value(payload) is not None:
            return payload
    return None


def _severity_source_payload(payloads: list[dict]) -> dict | None:
    """معتبرترین منبعی که شدت دارد (یا بالاترین شدت)."""
    for payload in payloads:
        if str(payload.get("severity") or "").strip():
            return payload
    return None


def _title_is_useful(title: str, cve_id: str) -> bool:
    """آیا عنوان واقعاً توصیفی است (نه فقط شناسه یا کلمه بی‌معنی مثل Affects/n/a)؟"""
    cleaned = title.strip()
    if len(cleaned) < 12:
        return False
    if cleaned.upper() == cve_id.upper():
        return False
    if cleaned.lower() in {"n/a", "affects", "vulnerability", "security advisory"}:
        return False
    return True


def _best_title(cve_id: str, ordered_payloads: list[dict], primary: dict) -> str:
    """عنوان توصیفی (اولویت با منبع مبنا، سپس منابع معتبر دیگر)."""
    for payload in ordered_payloads:
        title = str(payload.get("title") or payload.get("document_title") or "").strip()
        if _title_is_useful(title, cve_id):
            return title
    for payload in ordered_payloads:
        title = str(payload.get("document_title") or payload.get("title") or "").strip()
        if title and title.upper() != cve_id.upper():
            return title
    return str(primary.get("document_title") or primary.get("title") or cve_id).strip()


def _unique_strings(payloads: list[dict], key: str) -> list[str]:
    """یکپارچه‌سازی فهرست رشته‌های یک فیلد در میان منابع (بدون تکرار)."""
    values: list[str] = []
    for payload in payloads:
        for item in payload.get(key) or []:
            text = str(item).strip()
            if text and text not in values:
                values.append(text)
    return values


def _merge_ranges(payloads: list[dict], key: str, product_key: str) -> list[dict]:
    """ادغام بازه‌ها/وصله‌های همه منابع با حذف تکراری‌های هم‌معنی.

    هر بازه ادغام‌شده با نام منبع و شناسه رکورد منبعش برچسب می‌خورد
    (`source` و `record_id`) تا قابل ردیابی باشد.
    """
    merged: list[dict] = []
    seen: set[tuple] = set()
    for payload in payloads:
        source_name = str(payload.get("source_name") or "").strip() or "knowledge_base"
        record_id = str(payload.get("record_id") or "")
        for item in payload.get(key) or []:
            if not isinstance(item, dict):
                continue
            owned = version_hint.owns_range(product_key, item) if product_key else True
            if key == "affected_ranges":
                signature = (
                    item.get("version_start"), item.get("version_start_inclusive"),
                    item.get("version_end"), item.get("version_end_inclusive"),
                    bool(item.get("match_all")), str(item.get("status") or ""),
                    str(item.get("confidence") or ""), owned,
                    "" if owned else f"{item.get('cpe_product')}|{item.get('package')}",
                )
            else:
                signature = (owned, json.dumps(item, sort_keys=True,
                                                ensure_ascii=False, default=str))
            if signature in seen:
                continue
            seen.add(signature)
            tagged = dict(item)
            tagged.setdefault("source", source_name)
            if record_id:
                tagged.setdefault("record_id", record_id)
            merged.append(tagged)
    return merged


def _build_sources(payloads: list[dict], product_key: str,
                   basis: dict | None = None, asset: dict | None = None) -> list[dict]:
    """ساخت فهرست منابع یک CVE؛ منبع مبنا اول، بقیه به ترتیب اعتبار منبع."""
    entries: list[dict] = []
    seen: set[str] = set()
    for index, payload in enumerate(payloads):
        record_id = str(payload.get("record_id") or "")
        source_name = str(payload.get("source_name") or "").strip().lower()
        key = record_id or f"{source_name}:{index}"
        if key in seen:
            continue
        seen.add(key)
        entries.append(_source_entry(payload, product_key, basis=basis, asset=asset))
    if not entries:
        return []
    primary = next((entry for entry in entries if entry.get("basis")), entries[0])
    rest = [entry for entry in entries if entry is not primary]
    rest.sort(key=lambda entry: (
        int(entry.get("authority") or 9),
        str(entry.get("source") or ""),
        str(entry.get("chunk_id") or ""),
    ))
    return [primary] + rest


def _source_entry(payload: dict, product_key: str, basis: dict | None = None,
                  asset: dict | None = None) -> dict:
    """اطلاعات کامل یک منبع: نام، لینک، CVSS/شدت/KEV/CWE، بازه‌ها، توضیح و سهم آن."""
    record_id = str(payload.get("record_id") or "")
    source_name = str(payload.get("source_name") or "").strip() or "knowledge_base"
    entry: dict = {
        "source": source_name,
        "record_id": record_id,
        "chunk_id": _chunk_id(product_key, record_id),
        "authority": _payload_authority(payload),
    }
    if basis is not None and payload is basis:
        entry["basis"] = True
    url = str(payload.get("source_url") or "").strip()
    if url:
        entry["url"] = url
    source_type = str(payload.get("source_type") or "").strip()
    if source_type:
        entry["type"] = source_type
    cvss = _cvss_value(payload)
    if cvss is not None:
        entry["cvss_score"] = round(max(0.0, min(10.0, cvss)), 1)
    severity = str(payload.get("severity") or "").strip()
    if severity:
        entry["severity"] = severity
    if payload.get("cisa_kev") or payload.get("known_exploited"):
        entry["kev"] = True
        if payload.get("kev_date_added"):
            entry["kev_date_added"] = str(payload.get("kev_date_added"))
    cwe = [str(item).strip() for item in (payload.get("cwe") or []) if str(item).strip()]
    if cwe:
        entry["cwe"] = cwe
    for key in ("affected_ranges", "unaffected_ranges", "fixed"):
        compact = compact_ranges(payload.get(key))
        if compact:
            entry[key] = compact
    description = str(payload.get("description") or "").strip()
    if description:
        entry["description"] = description[:800]
    supports = _supports_text(payload)
    if supports:
        entry["supports"] = supports
    return entry


def _is_vendor_payload(payload: dict) -> bool:
    """آیا رکورد مشاوره رسمی صاحب محصول است (مبنای اول برای بازه نسخه)؟"""
    source_type = str(payload.get("source_type") or "").strip().lower()
    if source_type == "vendor_advisory":
        return True
    name = str(payload.get("source_name") or "").strip().lower()
    return any(token in name for token in ("security", "psirt", "releasenotes"))


def _branch(version: str) -> str:
    """شاخه نسخه (major.minor) برای منطق وصله‌های مشاوره vendor."""
    parts = str(version or "").split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else str(version or "")


def _fixed_only_verdict(payload: dict, product_key: str,
                        asset: dict | None) -> tuple[str, str] | None:
    """حکم نسخه برای منبع vendor که فقط «نسخه‌های وصله» دارد (بدون بازه آسیب‌پذیر).

    منطق شاخه‌ای: نسخه پایین‌تر از وصله شاخه خودش => در بازه؛ برابر/بالاتر از وصله
    شاخه => وصله‌شده (خارج از بازه)؛ شاخه بدون وصله و پایین‌تر از بالاترین وصله =>
    طبق مشاوره (همه نسخه‌های قبل از وصله‌ها) آسیب‌پذیر است.
    """
    if not asset:
        return None
    version = str(asset.get("version") or asset.get("package_version") or "").strip()
    if not version:
        return None
    fixed = [str(item.get("version")).strip()
             for item in (payload.get("fixed") or [])
             if isinstance(item, dict) and str(item.get("version") or "").strip()]
    if not fixed:
        return None
    name = str(payload.get("source_name") or "").strip() or "vendor"
    try:
        same_branch = [item for item in fixed if _branch(item) == _branch(version)]
        if same_branch:
            if any(_vercmp(version, item) >= 0 for item in same_branch):
                return ("out_of_range",
                        f"طبق مشاوره {name}: نسخه {version} برابر/بالاتر از نسخه وصله "
                        f"{min(same_branch, key=functools.cmp_to_key(_vercmp))} "
                        f"در شاخه {_branch(version)} است")
            return ("in_range",
                    f"طبق مشاوره {name}: نسخه {version} پایین‌تر از نسخه وصله "
                    f"{min(same_branch, key=functools.cmp_to_key(_vercmp))} "
                    f"در شاخه {_branch(version)} است")
        max_fixed = max(fixed, key=functools.cmp_to_key(_vercmp))
        if _vercmp(version, max_fixed) >= 0:
            return ("out_of_range",
                    f"طبق مشاوره {name}: نسخه {version} برابر/بالاتر از بالاترین "
                    f"نسخه وصله اعلام‌شده ({max_fixed}) است")
        return ("in_range",
                f"طبق مشاوره {name}: نسخه {version} پایین‌تر از بالاترین نسخه وصله "
                f"اعلام‌شده ({max_fixed}) است و شاخه {_branch(version)} وصله‌ای ندارد؛ "
                "طبق مشاوره آسیب‌پذیر است")
    except Exception:  # noqa: BLE001 - مقایسه ناموفق => بدون حکم
        return None


def _source_version_verdict_detail(payload: dict, product_key: str,
                                   asset: dict | None) -> tuple[str | None, str]:
    """حکم این منبع درباره نسخه کاربر + توضیح متنی (verdict، detail)."""
    if not asset or not str(asset.get("version") or asset.get("package_version") or "").strip():
        return None, ""
    ranges = payload.get("affected_ranges") or []
    if ranges:
        comparison = version_hint.compare(
            asset,
            {
                "product_key": product_key,
                "affected_ranges": ranges,
                "unaffected_ranges": payload.get("unaffected_ranges") or [],
                "fixed": payload.get("fixed") or [],
            },
        )
        if comparison.verdict in {"no_range", "no_version"}:
            return None, ""
        return comparison.verdict, comparison.detail
    if _is_vendor_payload(payload):
        derived = _fixed_only_verdict(payload, product_key, asset)
        if derived:
            return derived
    return None, ""


def _source_version_verdict(payload: dict, product_key: str,
                            asset: dict | None) -> str | None:
    """نظر این منبع درباره قرارگیری نسخه کاربر در بازه آسیب‌پذیر (یا None)."""
    verdict, _detail = _source_version_verdict_detail(payload, product_key, asset)
    return verdict


def _source_version_verdicts(ordered_payloads: list[dict], product_key: str,
                             asset: dict | None, *, basis_name: str = "") -> list[dict]:
    """حکم نسخه هر منبع به ترتیب اولویت (اولین مورد = معتبرترین/منبع مبنا)."""
    if not asset:
        return []
    out: list[dict] = []
    for payload in ordered_payloads:
        name = str(payload.get("source_name") or "").strip() or "knowledge_base"
        verdict, detail = _source_version_verdict_detail(payload, product_key, asset)
        out.append({
            "source": name,
            "authority": _payload_authority(payload),
            "basis": bool(basis_name and name == basis_name),
            "verdict": verdict,
            "detail": detail,
        })
    return out


def _detect_conflicts(cve_id: str, ordered_payloads: list[dict],
                      product_key: str, asset: dict | None,
                      version_verdicts: list[dict] | None = None) -> list[dict]:
    """تشخیص قطعی تناقض‌های بین منابع (CVSS، شدت، CWE و نتیجه مقایسه نسخه)."""
    if len(ordered_payloads) < 2:
        return []
    conflicts: list[dict] = []

    def add(field: str, about: str, values: list[tuple[str, str]],
            explanation: str) -> None:
        names: list[str] = []
        for name, _ in values:
            if name and name not in names:
                names.append(name)
        if len(names) < 2:
            return
        conflicts.append({
            "cve": cve_id,
            "field": field,
            "about": about,
            "between": names[:5],
            "explanation": explanation,
            "values": {name: value for name, value in values[:5]},
        })

    # ۱) اختلاف CVSS
    cvss_values: list[tuple[str, str]] = []
    for payload in ordered_payloads:
        value = _cvss_value(payload)
        if value is not None:
            name = str(payload.get("source_name") or "").strip() or "knowledge_base"
            cvss_values.append((name, str(round(value, 1))))
    if len({value for _, value in cvss_values}) > 1:
        chosen = _cvss_source_payload(ordered_payloads)
        chosen_name = str(chosen.get("source_name") or "") if chosen is not None else ""
        chosen_value = _cvss_value(chosen) if chosen is not None else None
        add("cvss", f"CVSS {cve_id}", cvss_values,
            f"CVSS در منابع متفاوت است ({'، '.join(f'{n}={v}' for n, v in cvss_values)})؛ "
            f"مقدار مبنا: {chosen_value} از منبع {chosen_name}.")

    # ۲) اختلاف شدت
    severity_values: list[tuple[str, str]] = []
    for payload in ordered_payloads:
        severity = str(payload.get("severity") or "").strip()
        if severity:
            name = str(payload.get("source_name") or "").strip() or "knowledge_base"
            severity_values.append((name, severity))
    if len({value.lower() for _, value in severity_values}) > 1:
        chosen = _severity_source_payload(ordered_payloads)
        chosen_name = str(chosen.get("source_name") or "") if chosen is not None else ""
        chosen_severity = str(chosen.get("severity") or "") if chosen is not None else ""
        add("severity", f"شدت {cve_id}", severity_values,
            f"شدت در منابع متفاوت است ({'، '.join(f'{n}={v}' for n, v in severity_values)})؛ "
            f"مقدار مبنا: {chosen_severity} از منبع {chosen_name}.")

    # ۳) اختلاف CWE (فقط وقتی مجموعه‌ها هم‌پوشانی/زیرمجموعه ندارند و واقعاً ناسازگارند)
    cwe_by_source: list[tuple[str, list[str]]] = []
    for payload in ordered_payloads:
        cwe = sorted({str(item).strip() for item in (payload.get("cwe") or []) if str(item).strip()})
        if cwe:
            name = str(payload.get("source_name") or "").strip() or "knowledge_base"
            cwe_by_source.append((name, cwe))
    if len(cwe_by_source) > 1:
        disjoint = False
        for index, (_, cwe_a) in enumerate(cwe_by_source):
            for _, cwe_b in cwe_by_source[index + 1:]:
                set_a, set_b = set(cwe_a), set(cwe_b)
                if not (set_a <= set_b or set_b <= set_a):
                    disjoint = True
        if disjoint:
            add("cwe", f"CWE {cve_id}",
                [(name, "، ".join(cwe)) for name, cwe in cwe_by_source],
                f"CWE در منابع متفاوت است ("
                f"{ '، '.join(f'{n}={v}' for n, v in [(name, '، '.join(cwe)) for name, cwe in cwe_by_source]) })؛ "
                "CWE منبع مبنا (و در نبود آن اجتماع منابع) مبنا قرار می‌گیرد.")

    # ۴) اختلاف نظر منابع در قرارگیری نسخه کاربر در بازه آسیب‌پذیر
    # ۴a) وقتی دو منبع حکم متضاد قطعی دارند (in_range و out_of_range)
    # ۴b) وقتی یک منبع حکم قطعی out_of_range دارد ولی منبع دیگری مدعی
    #     «همه نسخه‌ها آسیب‌پذیرند» (match_all با اطمینان high/medium) است؛
    #     یا منبع سوم فقط نسخه‌های وصله‌شده را اعلام کرده است.
    # حکم unknown بدون ادعای همه‌نسخه‌ها خودش تناقض نیست.
    if asset:
        if version_verdicts is None:
            version_verdicts = _source_version_verdicts(
                ordered_payloads, product_key, asset,
                basis_name=str(ordered_payloads[0].get("source_name") or "").strip())
        verdicts: list[tuple[str, str]] = []
        all_claims: list[str] = []
        fixed_only: list[tuple[str, int]] = []
        basis_name = str(ordered_payloads[0].get("source_name") or "").strip()
        basis_verdict = next(
            (str(item.get("verdict")) for item in version_verdicts
             if item.get("basis") and item.get("verdict")), None)
        if not basis_verdict:
            basis_verdict = next(
                (str(item.get("verdict")) for item in version_verdicts
                 if item.get("source") == basis_name and item.get("verdict")), None)
        for item in version_verdicts:
            name = str(item.get("source") or "").strip() or "knowledge_base"
            verdict = item.get("verdict")
            if verdict and name not in [n for n, _ in verdicts]:
                verdicts.append((name, str(verdict)))
        for payload in ordered_payloads:
            name = str(payload.get("source_name") or "").strip() or "knowledge_base"
            affected = payload.get("affected_ranges") or []
            claims_all = any(
                isinstance(item, dict) and item.get("match_all")
                and str(item.get("confidence") or "").lower() in {"high", "medium"}
                for item in affected)
            if claims_all:
                all_claims.append(name)
            elif payload.get("fixed") and not affected:
                fixed_only.append((name, len(payload.get("fixed") or [])))
        concrete = {verdict for _, verdict in verdicts}
        basis_note = ""
        if basis_verdict:
            basis_note = (f"منبع مبنا ({basis_name}) مبنا قرار گرفت و حکم «{basis_verdict}» دارد")
        else:
            top_name, top_verdict = verdicts[0] if verdicts else ("", "")
            if top_name:
                basis_note = (f"منبع مبنا ({basis_name or 'نامشخص'}) درباره نسخه حکمی ندارد؛ "
                              f"معتبرترین منبع دارای حکم ({top_name}) حکم «{top_verdict}» دارد")
        if "in_range" in concrete and "out_of_range" in concrete:
            add("version_range", f"بازه نسخه {cve_id}", verdicts,
                f"منابع در بازه آسیب‌پذیر برای نسخه {asset.get('version') or 'کاربر'} "
                f"اختلاف دارند ("
                f"{ '، '.join(f'{n}={v}' for n, v in verdicts)})؛ {basis_note}" + ".")
        elif "out_of_range" in concrete and all_claims:
            out_names = [name for name, verdict in verdicts if verdict == "out_of_range"]
            if out_names:
                pairs: list[tuple[str, str]] = []
                for name, verdict in verdicts:
                    if name in out_names and name not in [n for n, _ in pairs]:
                        pairs.append((name, "خارج از بازه"))
                for name in all_claims:
                    if name not in [n for n, _ in pairs]:
                        pairs.append((name, "همه نسخه‌ها"))
                for name, count in fixed_only:
                    if name not in [n for n, _ in pairs]:
                        pairs.append((name, f"{count} نسخه وصله"))
                if len([n for n, _ in pairs]) >= 2:
                    version = asset.get("version") or "کاربر"
                    fixed_part = ""
                    if fixed_only:
                        fixed_part = (
                            "؛ " + "، ".join(f"{name} ({count} نسخه وصله)"
                                             for name, count in fixed_only)
                            + " فقط نسخه‌های وصله‌شده را اعلام کرده‌اند")
                    add("version_range", f"بازه نسخه {cve_id}", pairs,
                        f"منابع درباره بازه نسخه {cve_id} برای نسخه {version} هم‌داستان نیستند: "
                        f"{'، '.join(out_names)} نسخه کاربر را خارج از بازه می‌داند، اما "
                        f"{'، '.join(all_claims)} مدعی آسیب‌پذیری همه نسخه‌هاست"
                        f"{fixed_part}؛ {basis_note or 'ارزیابی قطعی روی اجتماع بازه‌ها انجام می‌شود'}.")
    return conflicts


def _supports_text(payload: dict) -> str:
    """خلاصه این‌که این منبع چه اطلاعاتی را تأمین کرده است."""
    parts: list[str] = []
    affected = payload.get("affected_ranges") or []
    if affected:
        parts.append(f"{len(affected)} بازه نسخه آسیب‌پذیر")
    if payload.get("unaffected_ranges"):
        parts.append(f"{len(payload.get('unaffected_ranges') or [])} بازه غیرآسیب‌پذیر")
    if payload.get("fixed"):
        parts.append(f"{len(payload.get('fixed') or [])} نسخه وصله")
    cvss = _cvss_value(payload)
    if cvss is not None:
        parts.append(f"CVSS {round(cvss, 1)}")
    severity = str(payload.get("severity") or "").strip()
    if severity:
        parts.append(f"شدت {severity}")
    cwe = [str(item) for item in (payload.get("cwe") or []) if str(item).strip()]
    if cwe:
        parts.append("CWE: " + "، ".join(cwe[:3]))
    if payload.get("cisa_kev") or payload.get("known_exploited"):
        kev_date = payload.get("kev_date_added")
        parts.append("KEV" + (f" (افزوده‌شده {kev_date})" if kev_date else ""))
    if str(payload.get("description") or "").strip():
        parts.append("شرح آسیب‌پذیری")
    return " · ".join(parts)
