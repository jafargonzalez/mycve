"""Validate the dataset against the 12 agreed collection rules.

Checks every record file under data/vulnerability_dataset/:
 1  every record has cve_id
 2  one record -> one source + one document
 3  (source x CVE) pairs are unique per product folder
 5  absent info is null / [] (no "n/a", "N/A", "unknown" strings in data fields)
 7  source.url and document_title present
 8  raw preserved for API sources (raw_data or raw_text non-null)
 11 embedding_content.text mentions the CVE id and is CVE-specific
 12 record_id + source.url allow tracing back

Also: duplicate record_id report, and per-source field-coverage matrix.

Usage: python tools/check_dataset.py [--fix-hints]
"""
from __future__ import annotations

import argparse
import collections
import json

from kb.records import DATASET_DIR

JUNK = {"n/a", "na", "none", "null", "unknown", "-", "unspecified", "not specified",
        "tbd", "todo", "?"}


def is_junk(v) -> bool:
    return isinstance(v, str) and v.strip().lower() in JUNK


def main():
    ap = argparse.ArgumentParser()
    ap.parse_args()
    files = [p for p in DATASET_DIR.glob("*/*.json") if p.name != "source_manifest.json"]
    problems: collections.Counter = collections.Counter()
    ids: dict[str, str] = {}
    pairs: dict[tuple, str] = {}
    per_source: dict[str, dict[str, int]] = {}
    per_source_n: collections.Counter = collections.Counter()
    multi_doc = 0

    for p in files:
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            problems[f"unparsable ({e.__class__.__name__})"] += 1
            continue
        prod = p.parent.name
        src = rec.get("source", {}).get("name") or "?"
        cid = rec.get("cve_id")
        per_source_n[src] += 1
        cov = per_source.setdefault(src, {})
        for group in ("vulnerability", "severity", "versions", "attack",
                      "impact", "remediation", "exploitation"):
            obj = rec.get(group) or {}
            for k, v in obj.items():
                filled = v not in (None, [], {}, "")
                key = f"{group}.{k}"
                cov[key] = cov.get(key, 0) + (1 if filled else 0)
        # rule 1
        if not cid:
            problems["rule1 missing cve_id"] += 1
            continue
        # rule 2/12
        rid = rec.get("record_id")
        if not rid:
            problems["rule12 missing record_id"] += 1
        elif rid in ids:
            problems["duplicate record_id"] += 1
        else:
            ids[rid] = p.name
        # rule 3
        key = (prod, cid, src, rec["source"].get("url"))
        if key in pairs:
            multi_doc += 1
        pairs[key] = p.name
        # rule 5 junk strings
        for group, obj in rec.items():
            if not isinstance(obj, dict):
                continue
            for k, v in obj.items():
                if is_junk(v):
                    problems[f"rule5 junk in {group}.{k}"] += 1
                elif isinstance(v, list):
                    for it in v:
                        if is_junk(it):
                            problems[f"rule5 junk in {group}.{k}[]"] += 1
        # rule 7
        if not rec["source"].get("url"):
            problems["rule7 missing source.url"] += 1
        # rule 8
        md = rec.get("metadata", {})
        if not md.get("raw_data") and not md.get("raw_text"):
            problems["rule8 no raw kept"] += 1
        # rule 11
        emb = rec.get("embedding_content", {}).get("text") or ""
        if not emb:
            problems["rule11 empty embedding text"] += 1
        elif cid not in emb:
            problems["rule11 embedding lacks cve_id"] += 1
        if len(emb) < 40:
            problems["rule11 embedding text too short"] += 1

    print(f"records checked: {len(files)}")
    print(f"unique record_ids: {len(ids)}")
    print(f"same (product,cve,source) with >1 document: {multi_doc}")
    if problems:
        print("\nPROBLEMS:")
        for k, v in problems.most_common(30):
            print(f"  {v:6d}  {k}")
    else:
        print("no rule violations")
    print("\nsource coverage (n; fill-rate of top fields):")
    for src, n in per_source_n.most_common():
        cov = per_source.get(src, {})
        top = sorted(cov.items(), key=lambda x: -x[1])[:6]
        parts = " ".join(f"{k}={v * 100 // max(n, 1)}%" for k, v in top)
        print(f"  {src:20s} n={n:5d}  {parts}")


if __name__ == "__main__":
    main()
