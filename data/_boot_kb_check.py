from agent import search
hits = search.search_cves("CVE-2023-7028 GitLab password reset", limit=3)
print("kb hits:", len(hits))
for h in hits[:3]:
    print(h.cve_id if hasattr(h, "cve_id") else h)
