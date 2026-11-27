"""KB stats for DATA.md.

(1) Qdrant: total points, points per source, distinct CVEs, how many records
    carry no version range at all (a known gap).
(2) Chunking unit: rebuilds the REAL dense text for every record on disk
    (kb/texts.build_dense_text) and reports the size distribution.
usage: python tools/_kb_stats.py
"""
import io
import json
import os
import statistics
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qdrant_client import QdrantClient  # noqa: E402
from src import config  # noqa: E402

client = QdrantClient(url=config.QDRANT_URL)
col = client.get_collection(config.QDRANT_COLLECTION)
print("collection:", config.QDRANT_COLLECTION, "| points:", col.points_count)

cves, per_src, no_range = set(), {}, 0
total = off = 0
while True:
    pts, off = client.scroll(config.QDRANT_COLLECTION, limit=512, offset=off,
                             with_payload=True, with_vectors=False)
    for p in pts:
        pl = p.payload or {}
        total += 1
        cves.add(pl.get("cve_id"))
        per_src[pl.get("source_name", "?")] = per_src.get(pl.get("source_name", "?"), 0) + 1
        if not (pl.get("affected_ranges") or pl.get("affected_version_tokens")
                or pl.get("match_all_affected")):
            no_range += 1
    if off is None:
        break
print("scrolled:", total, "| distinct CVEs:", len(cves))
print("\n-- points per source --")
for k, v in sorted(per_src.items(), key=lambda kv: -kv[1]):
    print(f"{k:22s} {v:7d}")
print(f"\n-- records with NO usable version info: {no_range} "
      f"({100 * no_range / max(1, total):.1f}%)")

# --- chunking unit: real dense text per record ------------------------------
from kb import normalize, texts  # noqa: E402

sizes, nrec, bad = [], 0, 0
per_src_disk = {}
for d in sorted(config.DATASET_DIR.iterdir()):
    if not d.is_dir():
        continue
    for f in d.rglob("*.json"):
        try:
            rec = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            bad += 1
            continue
        nrec += 1
        sname = (rec.get("source") or {}).get("name", "?")
        per_src_disk[sname] = per_src_disk.get(sname, 0) + 1
        sizes.append(len(texts.build_dense_text(rec, normalize.normalize_record(rec))))
sizes.sort()
n = len(sizes)
print(f"\n-- dataset records on disk: {nrec} (unreadable {bad}) --")
for k, v in sorted(per_src_disk.items(), key=lambda kv: -kv[1]):
    print(f"{k:22s} {v:7d}")
print("\n-- Dense Text length, chars (budget "
      f"{texts._DENSE_BUDGET}) --")
print("min", sizes[0], "| p25", sizes[n // 4], "| median", sizes[n // 2],
      "| p75", sizes[3 * n // 4], "| p95", sizes[int(n * .95)],
      "| max", sizes[-1], "| mean", round(statistics.mean(sizes)))
print("records at the budget cap:",
      sum(1 for s in sizes if s >= texts._DENSE_BUDGET),
      f"({100 * sum(1 for s in sizes if s >= texts._DENSE_BUDGET) / n:.1f}%)")
