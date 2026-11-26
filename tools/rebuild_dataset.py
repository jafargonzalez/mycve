"""Rebuild the whole JSONL vulnerability dataset from cached + live sources.

Order matters: nvd/kev/ubuntu first (they define the CVE universe), then the
sources that only record CVEs already known (cve.org, vendor, cert, exploits),
and finally ghsa. Raw caches under data/raw are reused, so a rerun after the
first full crawl is fast and network-free.

Usage: python tools/rebuild_dataset.py [--keep]     (--keep = don't wipe first)
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time

from kb.records import DATASET_DIR

STEPS = [
    ["-m", "kb.build_records"],          # nvd + kev + ubuntu (offline cache)
    ["-m", "kb.collect_cveorg"],         # CVE.org CNA records
    ["-m", "kb.collect_vendor", "--max-pages", "30", "--max-depth", "1"],
    ["-m", "kb.collect_gitlab"],         # structured per-CVE JSONs
    ["-m", "kb.collect_cert", "--max", "400"],
    ["-m", "kb.collect_exploits"],
    ["-m", "kb.collect_ghsa"],
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    if not args.keep and DATASET_DIR.exists():
        import shutil
        shutil.rmtree(DATASET_DIR)
        print("[rebuild] dataset wiped")
    t0 = time.time()
    for step in STEPS:
        print("[rebuild] ==>", " ".join(step), flush=True)
        r = subprocess.run([sys.executable, *step])
        if r.returncode != 0:
            print(f"[rebuild] step failed rc={r.returncode}, continuing", flush=True)
    # counts
    import json
    n = 0
    per_src: dict[str, int] = {}
    for p in DATASET_DIR.glob("*/*.json"):
        if p.name == "source_manifest.json":
            continue
        n += 1
        src = p.stem.split("__")[-1]
        per_src[src] = per_src.get(src, 0) + 1
    print(f"[rebuild] {n} record files in {time.time() - t0:.0f}s")
    for s, c in sorted(per_src.items(), key=lambda x: -x[1]):
        print(f"   {s:18s} {c}")


if __name__ == "__main__":
    main()
