"""Probe the Qdrant collection: dense, sparse, hybrid and payload filtering.

Examples:
    python tools/probe_qdrant.py "privilege escalation in jenkins cli"
    python tools/probe_qdrant.py "rce" --product jenkins --exploited --limit 5
    python tools/probe_qdrant.py "CVE-2020-13920"
"""
from __future__ import annotations

import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from kb import qdrant_store as qs  # noqa: E402
from kb import vectors  # noqa: E402


def show(title, points):
    print(f"\n=== {title} ===")
    for i, p in enumerate(points, 1):
        pl = p.payload or {}
        print(f"{i:>2}. [{p.score:.4f}] {pl.get('cve_id'):<16} "
              f"{pl.get('source_name','?'):<14} sev={pl.get('severity')} "
              f"score={pl.get('cvss_score')} | "
              f"{(pl.get('title') or pl.get('description') or '')[:70]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("query")
    ap.add_argument("--product")
    ap.add_argument("--source")
    ap.add_argument("--severity", nargs="*")
    ap.add_argument("--exploited", action="store_true")
    ap.add_argument("--min-score", type=float)
    ap.add_argument("--limit", type=int, default=8)
    args = ap.parse_args()

    client = qs.get_client()
    qfilter = qs.filters(product=args.product, severity=args.severity or None,
                         known_exploited=True if args.exploited else None,
                         source_name=args.source, min_score=args.min_score)

    dv = vectors.embed_query_dense(args.query)
    sv = vectors.embed_sparse([args.query])[0]
    from qdrant_client import models
    dense = client.query_points(collection_name=qs.config.QDRANT_COLLECTION,
                                query=dv.tolist(), using=qs.DENSE,
                                limit=args.limit, with_payload=True,
                                query_filter=qfilter).points
    sparse = client.query_points(collection_name=qs.config.QDRANT_COLLECTION,
                                 query=models.SparseVector(indices=sv[0], values=sv[1]),
                                 using=qs.SPARSE, limit=args.limit,
                                 with_payload=True, query_filter=qfilter).points
    hybrid = qs.hybrid_search(client, args.query, limit=args.limit, qfilter=qfilter)

    show(f"DENSE  : {args.query}", dense)
    show(f"SPARSE : {args.query}", sparse)
    show(f"HYBRID (RRF): {args.query}", hybrid)


if __name__ == "__main__":
    main()
