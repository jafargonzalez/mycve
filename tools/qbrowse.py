"""Browse the local Qdrant database from the terminal (embedded mode, no server).

    python tools/qbrowse.py stats
    python tools/qbrowse.py search "unauthenticated rmi" --product activemq
    python tools/qbrowse.py filter --product jenkins --severity CRITICAL --exploited
    python tools/qbrowse.py get CVE-2020-13920
    python tools/qbrowse.py point activemq/CVE-2020-13920__activemq__cve_program.json
    python tools/qbrowse.py sources
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from qdrant_client import models  # noqa: E402

from kb import qdrant_store as qs  # noqa: E402
from src import config  # noqa: E402

COL = config.QDRANT_COLLECTION


def _row(p) -> str:
    pl = p.payload or {}
    return (f"{pl.get('cve_id','?'):<16} {pl.get('product_key','?'):<12} "
            f"{pl.get('source_name','?'):<14} sev={str(pl.get('severity')):<8} "
            f"cvss={str(pl.get('cvss_score')):<5} kev={str(pl.get('known_exploited')):<5}"
            + (f" [{p.score:.3f}] " if getattr(p, 'score', None) is not None else " ")
            + (pl.get("title") or pl.get("description") or "")[:60].replace("\n", " "))


def cmd_stats(client, _a):
    info = client.get_collection(COL)
    print(f"collection : {COL}")
    print(f"points     : {info.points_count}   indexed vectors: {info.indexed_vectors_count}")
    print(f"status     : {info.status}   config dim={getattr(info.config.params.vectors, 'dense', None)}")
    print(f"segments   : {len(info.payload_schema or {})} payload indexes:")
    for field, schema in (info.payload_schema or {}).items():
        print(f"   {field:<28} {schema.data_type.value:<10} pts={schema.points}")


def cmd_sources(client, _a):
    """Aggregate by product and source using scroll + python counting."""
    from collections import Counter
    prod, src, sev = Counter(), Counter(), Counter()
    offset = None
    while True:
        pts, offset = client.scroll(COL, limit=1024, offset=offset,
                                    with_payload=["product_key", "source_name", "severity"],
                                    with_vectors=False)
        for p in pts:
            prod[(p.payload or {}).get("product_key")] += 1
            src[(p.payload or {}).get("source_name")] += 1
            sev[(p.payload or {}).get("severity")] += 1
        if offset is None:
            break
    print("--- per product ---"); [print(f"  {k:<14} {v}") for k, v in prod.most_common()]
    print("--- per source ---"); [print(f"  {k:<20} {v}") for k, v in src.most_common()]
    print("--- per severity ---"); [print(f"  {str(k):<10} {v}") for k, v in sev.most_common()]


def cmd_search(client, a):
    qfilter = qs.filters(product=a.product, severity=a.severity or None,
                         known_exploited=True if a.exploited else None,
                         source_name=a.source, min_score=a.min_score)
    pts = qs.hybrid_search(client, a.query, limit=a.limit, qfilter=qfilter)
    for p in pts:
        print(_row(p))
    if not pts:
        print("(no hits)")


def cmd_filter(client, a):
    qfilter = qs.filters(product=a.product, severity=a.severity or None,
                         known_exploited=True if a.exploited else None,
                         source_name=a.source, min_score=a.min_score,
                         cve_id=a.cve)
    pts, _ = client.scroll(COL, limit=a.limit, scroll_filter=qfilter,
                           with_payload=True, with_vectors=False)
    for p in pts:
        print(_row(p))
    if not pts:
        print("(no matches)")


def cmd_get(client, a):
    pts, _ = client.scroll(COL, limit=a.limit,
                           scroll_filter=models.Filter(must=[models.FieldCondition(
                               key="cve_id", match=models.MatchValue(value=a.cve_id))]),
                           with_payload=True, with_vectors=False)
    for p in pts:
        print(_row(p))


def cmd_point(client, a):
    """Show the FULL stored point for one dataset file -> traceability check."""
    want = str(pathlib.PurePath(a.raw_ref))
    pts, _ = client.scroll(COL, limit=1,
                           scroll_filter=models.Filter(must=[models.FieldCondition(
                               key="raw_ref", match=models.MatchValue(value=want))]),
                           with_payload=True, with_vectors=True)
    if not pts:
        print("no point with raw_ref =", want)
        return
    p = pts[0]
    print("point id:", p.id)
    print("vectors : dense dim =", len(p.vector["dense"]),
          "| sparse terms =", len(p.vector["sparse"].indices))
    print("payload :", json.dumps(p.payload, indent=1, ensure_ascii=False)[:4000])


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("stats")
    sub.add_parser("sources")
    sp = sub.add_parser("search"); sp.add_argument("query")
    f = sub.add_parser("filter")
    for p in (sp, f):
        p.add_argument("--product"); p.add_argument("--source")
        p.add_argument("--severity", nargs="*"); p.add_argument("--exploited", action="store_true")
        p.add_argument("--min-score", type=float); p.add_argument("--limit", type=int, default=15)
    f.add_argument("--cve")
    gp = sub.add_parser("get"); gp.add_argument("cve_id"); gp.add_argument("--limit", type=int, default=20)
    pt = sub.add_parser("point"); pt.add_argument("raw_ref")
    a = ap.parse_args()
    client = qs.get_client()
    try:
        {"stats": cmd_stats, "sources": cmd_sources, "search": cmd_search,
         "filter": cmd_filter, "get": cmd_get, "point": cmd_point}[a.cmd](client, a)
    finally:
        client.close()


if __name__ == "__main__":
    main()
