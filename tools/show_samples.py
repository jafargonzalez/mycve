"""Show KB status + raw samples per source, to decide normalization/chunking.

Usage: python tools/show_samples.py [nvd|ghsa|kev|ubuntu|osv] [n]
"""
from __future__ import annotations

import json
import sys

import kb_status_common as K

src = (sys.argv[1] if len(sys.argv) > 1 else "")
n = int(sys.argv[2]) if len(sys.argv) > 2 else 2

con = K.connect()
print("=== KB status ===")
for t in ("cves", "docs", "chunks", "distro_status", "pages", "emb"):
    print(f"{t:15s}", con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
print("kev:", con.execute("SELECT COUNT(*) FROM cves WHERE kev=1").fetchone()[0])
print("by sources:", con.execute(
    "SELECT sources, COUNT(*) FROM cves GROUP BY sources ORDER BY 2 DESC LIMIT 8"
).fetchall())
print("by product:", con.execute(
    "SELECT product_key, COUNT(*) FROM cves GROUP BY product_key ORDER BY 2 DESC LIMIT 10"
).fetchall())

print("\n=== SAMPLE CVE ROWS ===")
rows = con.execute(
    "SELECT id, product_key, cvss, kev, sources, description, cpe_matches "
    "FROM cves WHERE product_key IS NOT NULL ORDER BY RANDOM() LIMIT ?", (n,)
).fetchall()
for r in rows:
    print("-" * 70)
    print(f"{r[0]} | product={r[1]} | cvss={r[2]} | kev={r[3]} | sources={r[4]}")
    print("desc:", (r[5] or "")[:300])
    cm = json.loads(r[6] or "[]")
    for m in cm[:6]:
        print("  range:", {k: v for k, v in m.items() if v})

print("\n=== SAMPLE DOCS/CHUNKS (how text looks now) ===")
for d, s, u in con.execute(
        "SELECT id, source, url FROM docs ORDER BY RANDOM() LIMIT 3").fetchall():
    print("-" * 70)
    print(f"doc={d} source={s}\n     url={u}")
    for (cid, txt) in con.execute(
            "SELECT id, text FROM chunks WHERE doc_id=? ORDER BY ord LIMIT 2", (d,)):
        print(f"  chunk {cid} ({len(txt)} chars):")
        print("   ", txt[:220].replace("\n", " | "))

if src:
    print(f"\n=== RAW cached files for source={src} ===")
    K.dump_raw(src, n)
