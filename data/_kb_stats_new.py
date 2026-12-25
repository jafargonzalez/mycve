# -*- coding: utf-8 -*-
"""آمار کالکشن برای DATA.md"""
import collections
import json

from qdrant_client import QdrantClient

client = QdrantClient(url="http://localhost:6333", timeout=60)
name = "vulnerabilities_v1"
info = client.get_collection(name)
out = {"points": info.points_count, "vectors": str(info.config.params.vectors)}

sources = collections.Counter()
products = collections.Counter()
cves = set()
severity = collections.Counter()
no_range = 0
full = 0
offset = None
while True:
    points, offset = client.scroll(collection_name=name, limit=1000, offset=offset,
                                   with_payload=True, with_vectors=False)
    for pt in points:
        p = pt.payload or {}
        sources[p.get("source_name") or "?"] += 1
        products[p.get("product_key") or "?"] += 1
        cves.add(p.get("cve_id"))
        severity[str(p.get("severity") or "none")] += 1
        if p.get("affected_ranges"):
            full += 1
        else:
            no_range += 1
    if offset is None:
        break

out["unique_cves"] = len(cves)
out["sources"] = dict(sources.most_common())
out["products"] = dict(products.most_common())
out["severity"] = dict(severity.most_common())
out["records_with_affected_ranges"] = full
out["records_without_affected_ranges"] = no_range
open("data/_kb_stats_new.json", "w", encoding="utf-8").write(
    json.dumps(out, ensure_ascii=False, indent=1))
print("done")