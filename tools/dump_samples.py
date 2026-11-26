"""Dump readable samples of every collected source into data/samples/.

Creates one .md file per source with a few full examples, so a human can
review how the data looks before deciding normalization/chunking.

Usage: python tools/dump_samples.py
"""
from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, ".")

from src import config, kb  # noqa: E402

OUT = config.DATA_DIR / "samples"
OUT.mkdir(exist_ok=True)


def w(f, *lines):
    f.write("\n".join(str(x) for x in lines) + "\n")


def pretty(obj, limit=3500):
    s = json.dumps(obj, indent=1, ensure_ascii=False)
    return s[:limit] + ("\n... (truncated)" if len(s) > limit else "")


def nvd_samples():
    files = sorted((config.RAW_DIR / "nvd").glob("*.json"))
    # pick windows that actually contain data
    picked, seen_products = [], set()
    for fp in files:
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            continue
        # prefer records with rich configurations
        rich = next((v for v in vulns
                     if len(v["cve"].get("configurations", [])) > 0
                     and len(json.dumps(v)) > 4000), None)
        v = rich or vulns[0]
        prod = v["cve"].get("configurations", [{}])[0].get("nodes", [{}])[0] \
            .get("cpeMatch", [{}])[0].get("criteria", "?") if v["cve"].get("configurations") else "?"
        key = prod.split(":")[3] if ":" in prod else prod
        if key in seen_products:
            continue
        seen_products.add(key)
        picked.append((fp.name, v["cve"]))
        if len(picked) >= 3:
            break
    with (OUT / "01_NVD_raw.md").open("w", encoding="utf-8") as f:
        w(f, "# NVD — raw API records (as cached in data/raw/nvd/)\n")
        for name, cve in picked:
            w(f, f"\n---\n\n## {cve['id']}   (file: {name})\n\n```json",
              pretty(cve), "```\n")


def ubuntu_samples():
    files = sorted((config.RAW_DIR / "ubuntu").glob("*.json"))
    with (OUT / "02_ubuntu_tracker_raw.md").open("w", encoding="utf-8") as f:
        w(f, "# Ubuntu CVE tracker — raw (cached in data/raw/ubuntu/)\n")
        n = 0
        for fp in files:
            try:
                data = json.loads(fp.read_text(encoding="utf-8"))
            except Exception:
                continue
            cves = data.get("cves") or []
            if not cves:
                continue
            for cve in cves[:1]:
                w(f, f"\n---\n\n## {cve['id']}  (file: {fp.name})\n\n```json",
                  pretty(cve), "```\n")
                n += 1
            if n >= 3:
                break


def kev_sample():
    fp = config.RAW_DIR / "kev" / "kev.json"
    if not fp.exists():
        return
    data = json.loads(fp.read_text(encoding="utf-8"))
    with (OUT / "03_KEV_raw.md").open("w", encoding="utf-8") as f:
        w(f, "# CISA KEV — raw entries (cached in data/raw/kev/kev.json)\n")
        for v in data["vulnerabilities"][:4]:
            w(f, "\n```json", pretty(v), "```")


def normalized_samples():
    con = kb.connect()
    with (OUT / "04_normalized_sqlite.md").open("w", encoding="utf-8") as f:
        w(f, "# Normalized records — what the matching engine uses (kb.sqlite3)\n")
        w(f, "\nStats:", json.dumps(kb.stats(con)))
        ids = ["CVE-2024-6387", "CVE-2021-41773", "CVE-2022-26134"]
        rows = con.execute(
            "SELECT id, product_key, cvss, kev, sources, description, cpe_matches"
            " FROM cves WHERE id IN (%s)" % ",".join("?" * len(ids)), ids).fetchall()
        for cid, pk, cvss, kev, sources, desc, cm in rows:
            w(f, f"\n---\n\n## {cid}\n",
              f"- product_key: `{pk}`\n- cvss: {cvss}\n- kev: {kev}"
              f"\n- sources: {sources}\n- description: {desc[:400]}",
              "\n**parsed ranges (cpe_matches):**\n\n```json",
              pretty(json.loads(cm or "[]"), 2000), "```")
            ds = con.execute(
                "SELECT release, src_package, status, fixed_version"
                " FROM distro_status WHERE cve_id=? AND release IN"
                " ('jammy','focal','noble') ORDER BY release", (cid,)).fetchall()
            if ds:
                w(f, "\n**ubuntu distro_status (jammy/focal/noble):**\n")
                for r, p, s, fv in ds:
                    w(f, f"- {r} / {p}: **{s}** fixed=`{fv or '-'}`")


def current_chunks():
    con = kb.connect()
    with (OUT / "05_current_chunks.md").open("w", encoding="utf-8") as f:
        w(f, "# Current chunking (paragraph-based, 1400 chars) — for review\n")
        for cid in ("CVE-2024-6387", "CVE-2019-6111", "CVE-2021-41773"):
            rows = con.execute(
                "SELECT c.id, c.ord, c.text, d.source FROM chunks c"
                " JOIN docs d ON d.id=c.doc_id WHERE d.cve_ids LIKE ?"
                " ORDER BY c.doc_id, c.ord LIMIT 6", (f'%"{cid}"%',)).fetchall()
            w(f, f"\n---\n\n## chunks mentioning {cid}\n")
            for cid_c, ordn, text, source in rows:
                w(f, f"\n### `{cid_c}` [{source}] ({len(text)} chars)\n\n```\n"
                  + text[:900] + ("…" if len(text) > 900 else "") + "\n```")


def main():
    nvd_samples()
    ubuntu_samples()
    kev_sample()
    normalized_samples()
    current_chunks()
    print("written to", OUT)
    for p in sorted(OUT.glob("*.md")):
        print(f"  {p.name:28s} {p.stat().st_size//1024} KB")


if __name__ == "__main__":
    main()
