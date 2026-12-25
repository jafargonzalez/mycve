"""Qdrant collection `vulnerabilities_v1`: schema, payload indexes, point build.

One Point = one (CVE x source document) record.  Never merged across sources.
Point ids are UUID5(record_id) -> re-running ingest upserts the same points.

Collection layout (named vectors):
- "dense"  : 384-dim float32, Cosine          (BAAI/bge-small-en-v1.5)
- "sparse" : fastembed Qdrant/bm25 vectors,    index modifier=IDF
             (fastembed's BM25 emits term scores without corpus IDF; Qdrant's
             IDF modifier adds document-frequency weighting server side.)

Raw data stays in the JSON files; payload carries `raw_ref` (relative file path)
instead of copying raw_data.
"""
from __future__ import annotations

import pathlib
import uuid

from qdrant_client import QdrantClient, models

from core import config

DENSE, SPARSE = "dense", "sparse"
NS = uuid.UUID("22222222-2222-4222-8222-222222222222")  # fixed namespace

KEYWORD_INDEX = ["cve_id", "product_key", "vendor", "product", "product_family",
                 "component", "source_name", "source_type", "severity",
                 "attack_vector", "privileges_required", "user_interaction",
                 "cwe", "tags", "package_names", "release_versions",
                 "affected_version_tokens", "fixed_version_tokens"]
BOOL_INDEX = ["known_exploited", "cisa_kev", "exploit_available", "exploit_verified"]
FLOAT_INDEX = ["cvss_score"]
DATE_INDEX = ["published_at", "kev_due_date"]


def point_id(record_id: str, product_key: str | None = None) -> str:
    """Stable id. The product folder participates because one NVD document can
    legitimately exist as one record per product (never merged, never dropped)."""
    key = f"{product_key}::{record_id}" if product_key else record_id
    return str(uuid.uuid5(NS, key))


def get_client() -> QdrantClient:
    if config.QDRANT_URL:
        return QdrantClient(url=config.QDRANT_URL, api_key=config.QDRANT_API_KEY or None)
    config.QDRANT_DIR.mkdir(parents=True, exist_ok=True)
    return QdrantClient(path=str(config.QDRANT_DIR))


def ensure_collection(client: QdrantClient, recreate: bool = False) -> None:
    name = config.QDRANT_COLLECTION
    if recreate and client.collection_exists(name):
        client.delete_collection(name)
        if client.collection_exists(name):
            raise RuntimeError(f"could not drop collection {name}; delete "
                               f"{config.QDRANT_DIR}/collections manually")
    if client.collection_exists(name):
        return
    client.create_collection(
        collection_name=name,
        vectors_config={DENSE: models.VectorParams(size=config.DENSE_DIM,
                                                   distance=models.Distance.COSINE)},
        sparse_vectors_config={
            SPARSE: models.SparseVectorParams(
                index=models.SparseIndexParams(),
                modifier=models.Modifier.IDF)},
    )
    for field in KEYWORD_INDEX:
        client.create_payload_index(name, field_name=field,
                                    field_schema=models.KeywordIndexParams(type="keyword"))
    for field in BOOL_INDEX:
        client.create_payload_index(name, field_name=field,
                                    field_schema=models.BoolIndexParams(type="bool"))
    for field in FLOAT_INDEX:
        client.create_payload_index(name, field_name=field,
                                    field_schema=models.FloatIndexParams(type="float"))
    for field in DATE_INDEX:
        client.create_payload_index(name, field_name=field,
                                    field_schema=models.DatetimeIndexParams(type="datetime"))


# ------------------------------------------------------------------- payload


def _compact_range(r: dict) -> dict:
    return {k: r.get(k) for k in
            ("version_start", "version_start_inclusive", "version_end",
             "version_end_inclusive", "match_all", "platform", "package",
             "cpe_product", "status", "rule", "confidence") if r.get(k) is not None}


def _version_tokens(ranges: list[dict]) -> list[str]:
    toks = []
    for r in ranges:
        for k in ("version_start", "version_end"):
            v = r.get(k)
            if v:
                toks.append(str(v))
    return sorted(set(toks))


def _ref(r: dict) -> dict:
    return {"url": (r.get("url") or "")[:400],
            "title": (r.get("title") or "")[:200] or None,
            "type": r.get("type")}


def build_payload(rec: dict, norm: dict, json_path: pathlib.Path) -> dict:
    v = rec.get("vulnerability") or {}
    src = rec.get("source") or {}
    sev = rec.get("severity") or {}
    atk = rec.get("attack") or {}
    imp = rec.get("impact") or {}
    exp = rec.get("exploitation") or {}
    rem = rec.get("remediation") or {}
    ver = rec.get("versions") or {}
    nd, nv = norm.get("dates") or {}, norm.get("versions") or {}
    ne, nvt = norm.get("exploitation") or {}, norm.get("vulnerability") or {}
    cv = (sev.get("cvss") or [{}])[0]

    affected = [_compact_range(r) for r in nv.get("affected", [])][:60]
    unaffected = [_compact_range(r) for r in nv.get("unaffected", [])][:40]
    fixed = [{k: f.get(k) for k in
              ("version", "package", "platform", "date", "rule", "confidence")
              if f.get(k) is not None} for f in nv.get("fixed", [])][:60]
    confs = [r.get("confidence") for r in nv.get("affected", [])] + \
            [f.get("confidence") for f in nv.get("fixed", [])]
    min_conf = ("low" if "low" in confs else
                "medium" if "medium" in confs else "high" if confs else None)

    try:
        rel = str(json_path.relative_to(config.DATASET_DIR))
    except ValueError:
        rel = str(json_path)

    return {
        "record_id": rec["record_id"],
        "cve_id": rec["cve_id"],
        "product_key": json_path.parent.name,
        # vulnerability identity
        "vendor": v.get("vendor"), "product": v.get("product"),
        "product_family": v.get("product_family"), "component": v.get("component"),
        "title": (v.get("title") or "")[:300] or None,
        "description": v.get("description"),
        "vulnerability_type": nvt.get("vulnerability_type") or [],
        "cwe": nvt.get("cwe") or [],
        # source / provenance
        "source_name": src.get("name"), "source_type": src.get("type"),
        "source_url": src.get("url"), "document_id": src.get("document_id"),
        "document_title": (src.get("document_title") or "")[:300] or None,
        "source_language": src.get("language") or "en",
        "published_at": nd.get("published_at"),
        "updated_at": nd.get("updated_at"),
        "retrieved_at": nd.get("retrieved_at"),
        # severity
        "severity": sev.get("severity"),
        "cvss_score": cv.get("score"), "cvss_version": cv.get("version"),
        "cvss_vector": cv.get("vector"),
        # attack / impact
        "attack_vector": atk.get("vector"), "attack_complexity": atk.get("complexity"),
        "privileges_required": atk.get("privileges_required"),
        "user_interaction": atk.get("user_interaction"), "scope": atk.get("scope"),
        "impact_confidentiality": imp.get("confidentiality"),
        "impact_integrity": imp.get("integrity"),
        "impact_availability": imp.get("availability"),
        # versions: STRUCTURED ranges (no string version comparison in Qdrant);
        # range evaluation against a concrete version is done in code
        # (src/versions.py) using these objects.
        "affected_ranges": affected,
        "unaffected_ranges": unaffected,
        "fixed": fixed,
        "affected_platforms": (ver.get("affected_platforms") or [])[:30],
        "package_names": nv.get("package_names") or [],
        "affected_version_tokens": _version_tokens(nv.get("affected", [])),
        "fixed_version_tokens": sorted({f["version"] for f in fixed
                                        if f.get("version")}),
        "match_all_affected": any(r.get("match_all") for r in affected),
        # exploitation (normalized booleans: unknown -> null, not false)
        "exploit_available": ne.get("exploit_available"),
        "exploit_verified": ne.get("exploit_verified"),
        "known_exploited": ne.get("known_exploited"),
        "cisa_kev": ne.get("cisa_kev"),
        "kev_date_added": ne.get("kev_date_added"),
        "kev_due_date": ne.get("kev_due_date"),
        "ransomware_use": ne.get("ransomware_use"),
        # remediation / links
        "patches": [p[:300] if isinstance(p, str) else p
                    for p in (rem.get("patches") or [])][:10],
        "commits": rem.get("commits") or [],
        "release_versions": rem.get("release_versions") or [],
        "release_dates": [d for d in norm.get("remediation", {}).get("release_dates", [])
                          if d][:20],
        "references": [_ref(r) for r in (rec.get("references") or [])[:10]],
        "related_cves": rec.get("related_cves") or [],
        "related_advisories": rec.get("related_advisories") or [],
        "tags": rec.get("tags") or [],
        # traceability + quality
        "raw_ref": rel,
        "extraction_confidence": min_conf,
        "extraction_confidence_report": rec.get("metadata", {}).get("extraction_confidence"),
        "norm_rules": [nv.get("rules"), nvt.get("cwe_rule"), norm.get("dates", {}).get("rule"),
                       ne.get("rule")],
        # embedding bookkeeping
        "embed_version": config.EMBED_VERSION,
        "dense_model": config.DENSE_MODEL, "sparse_model": config.SPARSE_MODEL,
    }


def make_point(point_payload: dict, dense: list[float],
               sparse: tuple[list[int], list[float]]) -> models.PointStruct:
    return models.PointStruct(
        id=point_id(point_payload["record_id"], point_payload.get("product_key")),
        vector={DENSE: dense,
                SPARSE: models.SparseVector(indices=sparse[0], values=sparse[1])},
        payload=point_payload,
    )


# -------------------------------------------------------------------- queries


def filters(product: str | None = None, severity: list[str] | None = None,
            known_exploited: bool | None = None, source_name: str | None = None,
            cve_id: str | None = None, min_score: float | None = None
            ) -> models.Filter | None:
    must = []
    if product:
        must.append(models.FieldCondition(key="product_key", match=models.MatchValue(value=product)))
    if cve_id:
        must.append(models.FieldCondition(key="cve_id", match=models.MatchValue(value=cve_id)))
    if severity:
        must.append(models.FieldCondition(key="severity", match=models.MatchAny(any=severity)))
    if source_name:
        must.append(models.FieldCondition(key="source_name", match=models.MatchValue(value=source_name)))
    if known_exploited is not None:
        must.append(models.FieldCondition(key="known_exploited", match=models.MatchValue(value=known_exploited)))
    if min_score is not None:
        must.append(models.FieldCondition(key="cvss_score", range=models.Range(gte=min_score)))
    return models.Filter(must=must) if must else None


def hybrid_search(client: QdrantClient, query: str, limit: int = 10,
                  qfilter: models.Filter | None = None,
                  pool: int = 40) -> list[models.ScoredPoint]:
    """Dense + sparse prefetched, fused server-side with RRF."""
    from . import vectors
    qv = vectors.embed_query_dense(query).tolist()
    sv = vectors.embed_sparse([query])[0]
    res = client.query_points(
        collection_name=config.QDRANT_COLLECTION,
        prefetch=[
            models.Prefetch(query=qv, using=DENSE, limit=pool, filter=qfilter),
            models.Prefetch(query=models.SparseVector(indices=sv[0], values=sv[1]),
                            using=SPARSE, limit=pool, filter=qfilter),
        ],
        query=models.FusionQuery(fusion=models.Fusion.RRF),
        limit=limit, with_payload=True, query_filter=qfilter)
    return res.points
