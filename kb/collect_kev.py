"""Collect CISA KEV (Known Exploited Vulnerabilities).

cisa.gov blocks plain clients, so use the official GitHub mirror.
Marks cves.kev=1 and stores one small document per KEV entry.

Usage: python -m kb.collect_kev
"""
from __future__ import annotations

from core import config, kb
from core.http import Http

MIRRORS = [
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/m-bill/kev-data/main/known_exploited_vulnerabilities.json",
]


def main():
    http = Http(cache_dir=config.RAW_DIR / "kev")
    data = None
    for url in MIRRORS:
        try:
            data = http.get(url, cache_key="kev.json")
            break
        except RuntimeError as e:
            print("[kev] mirror failed:", e)
    if not isinstance(data, dict) or "vulnerabilities" not in data:
        print("[kev] FAILED to fetch KEV")
        return

    con = kb.connect()
    n = 0
    for v in data["vulnerabilities"]:
        cid = v["cveID"]
        row = con.execute("SELECT 1 FROM cves WHERE id=?", (cid,)).fetchone()
        con.execute(
            "UPDATE cves SET kev=1, kev_date=? WHERE id=?",
            (v.get("dateAdded"), cid))
        if not row:
            # KEV entry not in our product scope -> create a stub so the agent
            # still knows it is exploited, but it won't match a product.
            kb.upsert_cve(con, kb.CVERecord(
                id=cid, product_key=None, published=v.get("dateAdded"),
                description=v.get("vulnerabilityName", ""),
                cvss=None, cvss_vector=None, cvss_source=None,
                cpe_matches=[], references=[], raw=v), source="KEV")
            con.execute("UPDATE cves SET kev=1, kev_date=? WHERE id=?",
                        (v.get("dateAdded"), cid))
        n += 1
    kb.set_meta(con, "kev_count", n)
    kb.set_meta(con, "kev_version", data.get("catalogVersion"))
    kb.set_meta(con, "kev_collected_at", __import__("datetime").datetime.now().isoformat(timespec="seconds"))
    con.commit()
    marked = con.execute("SELECT COUNT(*) FROM cves WHERE kev=1").fetchone()[0]
    print(f"[kev] {n} entries processed, {marked} CVEs flagged")


if __name__ == "__main__":
    main()
