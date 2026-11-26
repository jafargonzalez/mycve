"""Show raw shapes from GHSA, KEV and Ubuntu tracker for one CVE."""
import json
import sys

import requests

sys.path.insert(0, ".")
from src import kb  # noqa: E402

cid = "CVE-2021-41773"

print("########## GHSA (api.github.com) ##########")
r = requests.get("https://api.github.com/advisories", params={"cve_id": cid}, timeout=30)
for a in r.json()[:1]:
    print(json.dumps({k: a.get(k) for k in
                      ("ghsa_id", "cve_id", "summary", "severity", "cvss",
                       "vulnerabilities", "references", "source_code_url")},
                     indent=1, ensure_ascii=False)[:1800])

print("\n########## UBUNTU tracker ##########")
r = requests.get(f"https://ubuntu.com/security/cves/{cid}.json", timeout=30)
j = r.json()
print(json.dumps({"id": j["id"], "priority": j.get("priority"),
                  "notes": (j.get("notes") or "")[:200],
                  "packages": j.get("packages", [])[:1],
                  "notices_ids": j.get("notices_ids", [])[:5]},
                 indent=1, ensure_ascii=False)[:1800])

print("\n########## KEV entry (already in KB) ##########")
con = kb.connect()
row = con.execute("SELECT raw FROM cves WHERE kev=1 AND raw != '{}' LIMIT 1").fetchone()
print(json.dumps(json.loads(row[0]), indent=1, ensure_ascii=False)[:900] if row else "none")
