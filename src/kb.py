"""Knowledge base: SQLite schema, document chunking, record helpers.

Tables
------
cves       one normalized record per CVE (ranges from NVD CPE, severity, KEV)
docs       source documents (NVD records, vendor advisory pages, trackers)
chunks     retrievable text pieces with metadata; chunk_id = '<doc_id>#c<n>'
distro_status  Ubuntu/Debian per-release package status (backport detection)
pages      fetched web pages cache (raw html + extract time)
emb        dense vectors per chunk

Chunking unit: paragraph group up to ~1400 chars with ~150 char overlap;
metadata keeps doc/source/url/cve mentions/product so claims stay traceable.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from dataclasses import dataclass

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
  id TEXT PRIMARY KEY,
  product_key TEXT,
  published TEXT, modified TEXT,
  description TEXT,
  cvss REAL, cvss_vector TEXT, cvss_source TEXT,
  kev INTEGER DEFAULT 0, kev_date TEXT,
  cpe_matches TEXT,          -- JSON list of parsed ranges
  references_json TEXT,      -- JSON list of {url, source, tags}
  sources TEXT,              -- JSON list of source names that carry this CVE
  raw TEXT
);
CREATE INDEX IF NOT EXISTS idx_cves_product ON cves(product_key);

CREATE TABLE IF NOT EXISTS docs (
  id TEXT PRIMARY KEY,
  source TEXT, url TEXT, title TEXT,
  product_key TEXT, cve_ids TEXT,   -- JSON list
  fetched_at TEXT, meta TEXT
);

CREATE TABLE IF NOT EXISTS chunks (
  id TEXT PRIMARY KEY,
  doc_id TEXT, ord INTEGER, text TEXT, meta TEXT
);
CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id);

CREATE TABLE IF NOT EXISTS distro_status (
  cve_id TEXT, distro TEXT, release TEXT, src_package TEXT,
  status TEXT, fixed_version TEXT, note TEXT,
  PRIMARY KEY (cve_id, distro, release, src_package)
);

CREATE TABLE IF NOT EXISTS pages (
  url_hash TEXT PRIMARY KEY,
  url TEXT, host TEXT, http_status INTEGER, fetched_at TEXT,
  text TEXT, product_key TEXT, cve_ids TEXT
);

CREATE TABLE IF NOT EXISTS emb (
  chunk_id TEXT PRIMARY KEY, dim INTEGER, vec BLOB
);

CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""


def connect(path=None) -> sqlite3.Connection:
    con = sqlite3.connect(str(path or config.KB_PATH))
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    return con


def set_meta(con: sqlite3.Connection, k: str, v):
    con.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (k, json.dumps(v, ensure_ascii=False)))


def get_meta(con: sqlite3.Connection, k: str, default=None):
    row = con.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return json.loads(row[0]) if row else default


# ------------------------------------------------------------------ chunking
_WS = re.compile(r"\s+")
CVE_IN_TEXT = re.compile(r"CVE-\d{4}-\d{4,}")


def chunk_text(text: str, max_chars: int = 1400, overlap: int = 150) -> list[str]:
    """Paragraph-group chunking with a small overlap between neighbors."""
    text = text.replace("\r\n", "\n").strip()
    paras = [p.strip() for p in re.split(r"\n\s*\n|\n(?=#{1,4} )", text) if p.strip()]
    if not paras:
        return []
    chunks: list[str] = []
    cur = ""
    for p in paras:
        # very long paragraph -> hard split on lines/sentences
        pieces = [p]
        if len(p) > max_chars:
            pieces, buf = [], ""
            for line in p.splitlines() or [p]:
                if len(buf) + len(line) + 1 > max_chars and buf:
                    pieces.append(buf)
                    buf = line
                else:
                    buf = f"{buf}\n{line}".strip()
            if buf:
                pieces.append(buf)
        for piece in pieces:
            if len(cur) + len(piece) + 2 <= max_chars:
                cur = f"{cur}\n\n{piece}".strip()
            else:
                if cur:
                    chunks.append(cur)
                    tail = cur[-overlap:] if overlap else ""
                    cur = f"{tail}\n\n{piece}".strip() if tail else piece
                cur = cur[:max_chars + 200]
    if cur:
        chunks.append(cur)
    return [c for c in (s.strip() for s in chunks) if len(c) > 40]


def url_hash(url: str) -> str:
    return hashlib.sha1(url.encode()).hexdigest()[:16]


def add_doc(con: sqlite3.Connection, *, doc_id: str, source: str, url: str,
            title: str, text: str, product_key: str | None = None,
            cve_ids: list[str] | None = None, meta: dict | None = None) -> int:
    """Insert a document and its chunks. Returns chunk count. Idempotent."""
    cur = con.execute("SELECT 1 FROM docs WHERE id=?", (doc_id,))
    if cur.fetchone():
        return con.execute("SELECT COUNT(*) FROM chunks WHERE doc_id=?", (doc_id,)).fetchone()[0]
    if cve_ids is None:
        cve_ids = sorted(set(CVE_IN_TEXT.findall(text[:40000])))
    con.execute("INSERT OR REPLACE INTO docs(id,source,url,title,product_key,cve_ids,fetched_at,meta)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (doc_id, source, url, title[:300], product_key,
                 json.dumps(cve_ids), time.strftime("%Y-%m-%dT%H:%M:%S"),
                 json.dumps(meta or {}, ensure_ascii=False)))
    n = 0
    for i, ch in enumerate(chunk_text(text)):
        cid = f"{doc_id}#c{i}"
        cves_here = sorted(set(CVE_IN_TEXT.findall(ch)))
        con.execute("INSERT OR REPLACE INTO chunks(id,doc_id,ord,text,meta) VALUES(?,?,?,?,?)",
                    (cid, doc_id, i, ch,
                     json.dumps({"source": source, "url": url, "cves": cves_here,
                                 "chars": len(ch)}, ensure_ascii=False)))
        n += 1
    return n


@dataclass
class CVERecord:
    id: str
    product_key: str | None
    published: str | None
    description: str
    cvss: float | None
    cvss_vector: str | None
    cvss_source: str | None
    cpe_matches: list[dict]
    references: list[dict]
    raw: dict | None = None
    modified: str | None = None


def upsert_cve(con: sqlite3.Connection, r: CVERecord, source: str):
    row = con.execute("SELECT sources, cpe_matches, cvss FROM cves WHERE id=?", (r.id,)).fetchone()
    sources = [source]
    if row:
        sources = sorted(set(json.loads(row[0] or "[]")) | {source})
        # keep richer existing values when the new source is weaker
        if not r.cpe_matches and row[1]:
            r.cpe_matches = json.loads(row[1])
        if r.cvss is None and row[2] is not None:
            r.cvss, r.cvss_vector, r.cvss_source = row[2], None, "kept"
    con.execute(
        "INSERT OR REPLACE INTO cves(id,product_key,published,modified,description,cvss,"
        "cvss_vector,cvss_source,cpe_matches,references_json,sources,raw)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (r.id, r.product_key, r.published, r.modified, r.description, r.cvss,
         r.cvss_vector, r.cvss_source,
         json.dumps(r.cpe_matches, ensure_ascii=False),
         json.dumps(r.references, ensure_ascii=False),
         json.dumps(sources, ensure_ascii=False),
         json.dumps(r.raw or {}, ensure_ascii=False)))


def stats(con: sqlite3.Connection) -> dict:
    out = {}
    for t in ("cves", "docs", "chunks", "distro_status", "pages", "emb"):
        out[t] = con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    out["kev"] = con.execute("SELECT COUNT(*) FROM cves WHERE kev=1").fetchone()[0]
    out["no_ranges"] = con.execute(
        "SELECT COUNT(*) FROM cves WHERE cpe_matches IS NULL OR cpe_matches='[]'").fetchone()[0]
    out["chunk_len_avg"] = con.execute(
        "SELECT AVG(LENGTH(text)) FROM chunks").fetchone()[0]
    return out
