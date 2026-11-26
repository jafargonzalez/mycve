"""Helpers for tools/: connect to KB + dump raw cached source files."""
from __future__ import annotations

import json
import sys

sys.path.insert(0, ".")

from src import config, kb  # noqa: E402


def connect():
    return kb.connect()


def dump_raw(source: str, n: int = 1):
    import pathlib
    d = config.RAW_DIR / source
    if not d.exists():
        print("no cached raw dir:", d)
        return
    files = sorted(d.glob("*.json"))[:n]
    for f in files:
        print("=" * 70)
        print("FILE:", f.name, f"{f.stat().st_size // 1024}KB")
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            print("(not json)", e)
            continue
        if source == "nvd":
            vulns = data.get("vulnerabilities", [])
            print("totalResults:", data.get("totalResults"), "| returned:", len(vulns))
            if vulns:
                cve = vulns[0]["cve"]
                print(json.dumps(cve, indent=1, ensure_ascii=False)[:2500])
        elif source == "ubuntu":
            print(json.dumps(data, indent=1, ensure_ascii=False)[:2000])
        else:
            print(json.dumps(data, indent=1, ensure_ascii=False)[:2000])
