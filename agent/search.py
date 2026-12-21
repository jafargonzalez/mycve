"""جستجوی هیبریدی (dense + sparse + RRF) در کالکشن Qdrant."""
from __future__ import annotations

from dataclasses import dataclass, field

from qdrant_client import QdrantClient

from kb import qdrant_store

from . import config


@dataclass
class CveHit:
    """یک رکورد CVE که از نتیجه جستجو گرفته شده است."""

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


def search_cves(query: str, limit: int = config.SEARCH_LIMIT) -> list[CveHit]:
    """جستجوی هیبریدی و برگرداندن `limit` CVE یکتا (با حذف رکوردهای تکراری)."""
    client = QdrantClient(url=config.QDRANT_URL, timeout=30)
    # کمی بیشتر از limit می‌گیریم تا بعد از حذف تکراری‌ها همچنان limit مورد یکتا بماند
    points = qdrant_store.hybrid_search(client, query, limit=limit * 2, pool=limit * 2)
    hits: list[CveHit] = []
    seen: set[str] = set()
    for point in points:
        hit = _point_to_hit(point.payload or {})
        if not hit.cve_id or hit.cve_id in seen:
            continue
        seen.add(hit.cve_id)
        hits.append(hit)
        if len(hits) >= limit:
            break
    return hits


def _point_to_hit(payload: dict) -> CveHit:
    """تبدیل payload یک point در Qdrant به شیء CveHit."""
    product_key = str(payload.get("product_key") or "")
    record_id = str(payload.get("record_id") or "")
    return CveHit(
        cve_id=str(payload.get("cve_id") or ""),
        title=str(payload.get("document_title") or payload.get("title") or ""),
        description=str(payload.get("description") or "")[:900],
        source_name=str(payload.get("source_name") or ""),
        source_url=str(payload.get("source_url") or ""),
        severity=str(payload.get("severity") or ""),
        cvss_score=payload.get("cvss_score"),
        kev=bool(payload.get("cisa_kev") or payload.get("known_exploited")),
        product_key=product_key,
        record_id=record_id,
        chunk_id=f"{product_key}:{record_id}" if product_key and record_id else record_id,
        affected_ranges=(payload.get("affected_ranges") or [])[:8],
        unaffected_ranges=(payload.get("unaffected_ranges") or [])[:5],
        fixed=(payload.get("fixed") or [])[:10],
        vulnerability_type=[str(item) for item in (payload.get("vulnerability_type") or []) if str(item).strip()],
        cwe=[str(item) for item in (payload.get("cwe") or []) if str(item).strip()],
    )
