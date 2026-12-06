"""Tiny local web dashboard for the Qdrant `vulnerabilities_v1` collection.

The official dashboard (dashboard.qdrant.io / docker image) is not reachable
from this network, so this is a self-contained single-page UI that talks to the
local Qdrant REST/gRPC server through the existing project modules.

    .\\.venv\\Scripts\\python.exe tools\\qdash.py            -> http://localhost:8501

Features: collection stats, per-product/source counters, metadata filtering,
dense / sparse / hybrid (RRF) search with optional filters, full payload view
with raw_ref traceability back to the source JSON file.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

warnings.filterwarnings("ignore")
# works from the repo on Windows and from /app inside the docker image
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from qdrant_client import models  # noqa: E402

from kb import qdrant_store as qs  # noqa: E402
from kb import vectors  # noqa: E402
from src import config  # noqa: E402

PORT = 8501
COL = config.QDRANT_COLLECTION
_client = None


def client():
    global _client
    if _client is None:
        _client = qs.get_client()
    return _client


def _row(p, with_score=True):
    pl = p.payload or {}
    return {
        "score": round(float(p.score), 4) if getattr(p, "score", None) is not None else None,
        "id": p.id, "cve_id": pl.get("cve_id"), "product_key": pl.get("product_key"),
        "vendor": pl.get("vendor"), "source_name": pl.get("source_name"),
        "severity": pl.get("severity"), "cvss_score": pl.get("cvss_score"),
        "kev": pl.get("known_exploited"), "published_at": pl.get("published_at"),
        "vulnerability_type": pl.get("vulnerability_type") or [],
        "cwe": pl.get("cwe") or [], "raw_ref": pl.get("raw_ref"),
        "text": (pl.get("title") or pl.get("description") or "")[:220],
    }


def stats():
    c = client()
    info = c.get_collection(COL)
    return {"points": info.points_count, "status": str(info.status),
            "indexes": sorted((info.payload_schema or {}).keys()),
            "embed_version": config.EMBED_VERSION, "dense_model": config.DENSE_MODEL}


def make_filter(a):
    return qs.filters(product=a.get("product") or None,
                      severity=[s for s in (a.get("severity") or []) if s] or None,
                      known_exploited=True if a.get("exploited") else None,
                      source_name=a.get("source") or None,
                      cve_id=a.get("cve_id") or None,
                      min_score=a.get("min_score"))


def do_filter(a):
    pts, _ = client().scroll(COL, limit=min(int(a.get("limit", 50)), 200),
                             scroll_filter=make_filter(a), with_payload=True,
                             with_vectors=False)
    return [_row(p) for p in pts]


def do_search(a):
    q = a.get("query", "").strip()
    if not q:
        return []
    limit = min(int(a.get("limit", 10)), 50)
    flt = make_filter(a)
    c = client()
    mode = a.get("mode", "hybrid")
    if mode == "hybrid":
        pts = qs.hybrid_search(c, q, limit=limit, qfilter=flt)
    else:
        if mode == "dense":
            vec = vectors.embed_query_dense(q).tolist()
            using = qs.DENSE
        else:
            i, v = vectors.embed_sparse([q])[0]
            vec, using = models.SparseVector(indices=i, values=v), qs.SPARSE
        pts = c.query_points(COL, query=vec, using=using, limit=limit,
                             with_payload=True, query_filter=flt).points
    return [_row(p) for p in pts]


def point_detail(point_id):
    pts = client().retrieve(COL, ids=[point_id], with_payload=True, with_vectors=False)
    if not pts:
        return {}
    return pts[0].payload or {}


HTML = """<!doctype html><html><head><meta charset="utf-8">
<title>CVE Qdrant Dashboard</title><style>
body{font:13px/1.45 Segoe UI,Arial;background:#14161a;color:#dfe3ea;margin:0}
header{padding:10px 16px;background:#1d2129;display:flex;gap:18px;align-items:center;flex-wrap:wrap}
h1{font-size:15px;margin:0} .stat{color:#8fb7ff;font-weight:600}
main{padding:14px} fieldset{border:1px solid #2c313a;border-radius:8px;margin:0 0 12px;padding:10px 12px}
legend{color:#7ea6e8;font-size:12px;padding:0 6px}
input,select,button{background:#232833;color:#e8ecf3;border:1px solid #39414f;border-radius:6px;padding:5px 8px;margin:2px 6px 2px 0}
button{cursor:pointer;background:#2b5aa0;border-color:#3f76cc}
table{border-collapse:collapse;width:100%;background:#181b21}
th,td{border-bottom:1px solid #262b34;padding:5px 8px;text-align:left;vertical-align:top}
th{color:#9db6dd;position:sticky;top:0;background:#1d2129}
tr:hover td{background:#1f242d;cursor:pointer}
sev{font-weight:700}.CRITICAL{color:#ff5d5d}.HIGH{color:#ff9f5d}.MEDIUM{color:#ffd75d}.LOW{color:#7ee787}
pre{white-space:pre-wrap;background:#10131a;padding:12px;border-radius:8px;max-height:60vh;overflow:auto}
#modal{position:fixed;inset:0;background:rgba(0,0,0,.72);display:none;padding:4vh 8vw}
.badge{background:#233043;border-radius:10px;padding:1px 7px;color:#9cc4ff;font-size:11px;margin-right:4px}
</style></head><body>
<header><h1>Qdrant · <span id="col"></span></h1>
<span class="stat" id="points"></span><span id="idx" style="color:#7d8794"></span>
<span style="color:#7d8794" id="cfg"></span></header><main>
<fieldset><legend>Search (dense / sparse / hybrid RRF)</legend>
<input id="q" size="48" placeholder="e.g. HTTP request smuggling in nginx 1.18">
<select id="mode"><option>hybrid</option><option value="dense">dense only</option><option value="sparse">sparse only</option></select>
<button onclick="runSearch()">Search</button>
<span id="sinfo" style="color:#7d8794"></span></fieldset>
<fieldset><legend>Metadata filter</legend>
product <select id="product"><option value="">(any)</option></select>
source <select id="source"><option value="">(any)</option></select>
severity <select id="severity" multiple size="1"><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select>
<input id="cve_id" size="14" placeholder="CVE-...">
min CVSS <input id="min_score" size="4" placeholder="7">
<label><input type="checkbox" id="exploited"> KEV exploited</label>
limit <input id="limit" size="4" value="50">
<button onclick="runFilter()">Browse</button>
<span id="finfo" style="color:#7d8794"></span></fieldset>
<table><thead><tr><th>score</th><th>CVE</th><th>product</th><th>source</th><th>sev</th>
<th>cvss</th><th>KEV</th><th>published</th><th>types / CWE</th><th>title / description</th></tr></thead>
<tbody id="tb"></tbody></table>
</main><div id="modal" onclick="this.style.display='none'"><pre id="detail"></pre></div>
<script>
const $=id=>document.getElementById(id);
let LAST=[];
async function api(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body||{})});return r.json()}
async function boot(){const s=await (await fetch('/api/stats')).json();
 $('col').textContent=s.collection; $('points').textContent=s.points.toLocaleString()+' points';
 $('cfg').textContent=s.embed_version; $('idx').title=s.indexes.join(', ');
 $('idx').textContent=s.indexes.length+' payload indexes (hover)';
 const d=await api('/api/facets');
 d.products.forEach(p=>$('product').insertAdjacentHTML('beforeend',`<option>${p}</option>`));
 d.sources.forEach(p=>$('source').insertAdjacentHTML('beforeend',`<option>${p}</option>`));}
function fvals(){return{product:$('product').value,source:$('source').value,
 severity:[...$('severity').selectedOptions].map(o=>o.value),cve_id:$('cve_id').value,
 min_score:$('min_score').value?parseFloat($('min_score').value):null,
 exploited:$('exploited').checked,limit:parseInt($('limit').value)||50}}
function render(rows,info){LAST=rows;
 $('tb').innerHTML=rows.map((r,i)=>`<tr onclick="detail(${i})"><td>${r.score??''}</td>
 <td>${r.cve_id||''}</td><td>${r.product_key||''}</td><td>${r.source_name||''}</td>
 <td class="${r.severity||''}">${r.severity||''}</td><td>${r.cvss_score??''}</td>
 <td>${r.kev===true?'✔':''}</td><td>${r.published_at||''}</td>
 <td>${(r.vulnerability_type||[]).slice(0,2).map(t=>`<span class=badge>${t}</span>`).join('')}${(r.cwe||[]).join(',')}</td>
 <td>${(r.text||'').replaceAll('<','&lt;')}</td></tr>`).join('');
 info.textContent=rows.length+' hits'}
async function runSearch(){if(!$('q').value.trim())return;
 render(await api('/api/search',{query:$('q').value,mode:$('mode').value,limit:20,...fvals()}),$('sinfo'))}
async function runFilter(){render(await api('/api/filter',fvals()),$('finfo'))}
async function detail(i){const id=LAST[i].id;$('detail').textContent=JSON.stringify(await api('/api/point',{id}),null,1);$('modal').style.display='block'}
boot();
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200, ctype="application/json"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(HTML.encode(), ctype="text/html; charset=utf-8")
        elif self.path == "/api/stats":
            st = stats()
            st["collection"] = COL
            self._send(st)
        else:
            self._send({"error": "not found"}, 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        a = json.loads(self.rfile.read(n) or b"{}")
        try:
            if self.path == "/api/filter":
                self._send(do_filter(a))
            elif self.path == "/api/search":
                self._send(do_search(a))
            elif self.path == "/api/point":
                self._send(point_detail(a.get("id")))
            elif self.path == "/api/facets":
                prods, srcs, off = set(), set(), None
                c = client()
                while True:
                    pts, off = c.scroll(COL, limit=1024, offset=off,
                                        with_payload=["product_key", "source_name"],
                                        with_vectors=False)
                    for p in pts:
                        prods.add((p.payload or {}).get("product_key") or "?")
                        srcs.add((p.payload or {}).get("source_name") or "?")
                    if off is None:
                        break
                self._send({"products": sorted(prods), "sources": sorted(srcs)})
            else:
                self._send({"error": "not found"}, 404)
        except Exception as exc:                       # surface API errors to UI
            self._send({"error": str(exc)}, 500)


if __name__ == "__main__":
    host = os.getenv("qdash_host", "127.0.0.1")
    print(f"CVE dashboard on http://localhost:{PORT}")
    ThreadingHTTPServer((host, PORT), H).serve_forever()
