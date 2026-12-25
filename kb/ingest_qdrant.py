"""Ingest the JSON vulnerability dataset into Qdrant (`vulnerabilities_v1`).

Pipeline per record (one Point per CVE x source document, never merged):
    read .json -> validate -> normalize (rule-based) -> Dense Text + Sparse Text
    -> BGE dense vector + BM25 sparse vector -> payload (raw stays on disk)
    -> batched Upsert with a stable UUID point id.

Re-runs are idempotent: point id = UUID5(record_id), and records already in
Qdrant with the same embed_version are skipped (changed embed_version -> re-embedded).
Failures are logged per stage to data/ingest_failures.jsonl and can be replayed
with --retry-failed.

Usage:
    python -m kb.ingest_qdrant                      # everything
    python -m kb.ingest_qdrant --products openssh,activemq
    python -m kb.ingest_qdrant --limit 50 --dry-run # no Qdrant writes
    python -m kb.ingest_qdrant --recreate           # rebuild collection
    python -m kb.ingest_qdrant --retry-failed
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import time

from qdrant_client import models

from core import config
from . import normalize as nz
from . import qdrant_store as qs
from . import texts as tx
from . import vectors

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
STATUS_PATH = config.DATA_DIR / "ingest_status.json"


def write_status(**kw) -> None:
    """Live progress file (the Qdrant dir is locked while ingesting, so this
    is the way to watch progress / ETA from another terminal)."""
    kw["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    STATUS_PATH.write_text(json.dumps(kw, indent=1), encoding="utf-8")


def iter_records(products: list[str] | None, sources: list[str] | None):
    root = config.DATASET_DIR
    folders = sorted(p for p in root.iterdir() if p.is_dir())
    if products:
        folders = [p for p in folders if p.name in products]
    for folder in folders:
        for path in sorted(folder.glob("*.json")):
            if path.name in ("source_manifest.json", "records.jsonl"):
                continue
            src = path.stem.split("__")[-1]
            if sources and src not in sources:
                continue
            yield path


def validate(rec: dict) -> str | None:
    """Return an error string, or None when the record is ingestible."""
    if not isinstance(rec, dict):
        return "not an object"
    cid = rec.get("cve_id")
    if not cid or not CVE_RE.match(str(cid)):
        return f"bad cve_id: {cid!r}"
    src = (rec.get("source") or {}).get("name")
    if not src:
        return "missing source.name"
    if not rec.get("record_id"):
        return "missing record_id"
    emb = (rec.get("embedding_content") or {}).get("text") or ""
    if not emb and not (rec.get("vulnerability") or {}).get("description"):
        return "no text content at all"
    return None


def existing_ids(client) -> set[tuple[str, str]]:
    """(product_key, record_id) already stored with the current embed_version."""
    have: set[tuple[str, str]] = set()
    offset = None
    while True:
        pts, offset = client.scroll(
            collection_name=config.QDRANT_COLLECTION,
            limit=1024, offset=offset,
            with_payload=["record_id", "embed_version", "product_key"],
            with_vectors=False)
        for p in pts:
            if (p.payload or {}).get("embed_version") == config.EMBED_VERSION:
                have.add(((p.payload or {}).get("product_key"),
                          p.payload.get("record_id")))
        if offset is None:
            break
    return have


class Failures:
    def __init__(self, path: pathlib.Path, append: bool):
        self.path = path
        self.fh = open(path, "a" if append else "w", encoding="utf-8")

    def log(self, file: str, stage: str, error: str, record_id: str | None = None):
        self.fh.write(json.dumps({"file": str(file), "record_id": record_id,
                                  "stage": stage, "error": str(error)[:500],
                                  "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                      time.gmtime())}) + "\n")

    def close(self):
        self.fh.close()


def load_failed_paths(path: pathlib.Path) -> list[str]:
    if not path.exists():
        return []
    seen, out = set(), []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            f = json.loads(line).get("file")
        except Exception:
            continue
        if f and f not in seen:
            seen.add(f)
            out.append(f)
    return out


def process_batch(client, batch: list[tuple[pathlib.Path, dict, dict]],
                  fails: Failures, stats: dict) -> None:
    """Embed + upsert a list of (path, record, norm)."""
    dense_texts, sparse_texts = [], []
    for _p, rec, norm in batch:
        dense_texts.append(tx.build_dense_text(rec, norm))
        sparse_texts.append(tx.build_sparse_text(rec, norm))
    try:
        dense = vectors.embed_dense(dense_texts)
        sparse = vectors.embed_sparse(sparse_texts)
    except Exception as exc:                     # embedding stage failure
        stats["failed"]["embedding"] += len(batch)
        for p, rec, _n in batch:
            fails.log(p, "embedding", exc, rec.get("record_id"))
        return

    points = []
    for (p, rec, norm), d, s in zip(batch, dense, sparse):
        try:
            payload = qs.build_payload(rec, norm, p)
            points.append(qs.make_point(payload, d.tolist(), s))
        except Exception as exc:                 # payload build failure
            stats["failed"]["payload"] += 1
            fails.log(p, "payload", exc, rec.get("record_id"))
    if not points:
        return
    try:
        client.upsert(collection_name=config.QDRANT_COLLECTION, points=points,
                      wait=True)
        stats["upserted"] += len(points)
    except Exception as exc:                     # qdrant upload failure
        stats["failed"]["qdrant"] += len(points)
        for pt in points:
            fails.log(pt.payload.get("raw_ref", "?"), "qdrant", exc,
                      pt.payload.get("record_id"))


def run(args) -> int:
    products = args.products.split(",") if args.products else None
    sources = args.sources.split(",") if args.sources else None
    batch_size = args.batch or config.INGEST_BATCH

    client = None if args.dry_run else qs.get_client()
    try:
        return _run_inner(client, args, products, sources, batch_size)
    finally:
        if client is not None:
            try:                     # clean close -> local-mode state persists
                client.close()
            except Exception:
                pass


def _run_inner(client, args, products, sources, batch_size) -> int:
    if client is not None:
        qs.ensure_collection(client, recreate=args.recreate)

    skip: set[tuple[str, str]] = set()
    if client is not None and not args.recreate and not args.retry_failed:
        skip = existing_ids(client)
        print(f"[ingest] {len(skip)} records already stored "
              f"(embed_version={config.EMBED_VERSION}) -> will skip")

    retry = load_failed_paths(config.INGEST_FAILURES) if args.retry_failed else None
    if retry:
        print(f"[ingest] retrying {len(retry)} previously failed files")

    fails = Failures(config.INGEST_FAILURES, append=args.retry_failed)
    stats = {"read": 0, "invalid": 0, "skipped": 0, "prepared": 0, "upserted": 0,
             "failed": {"validation": 0, "embedding": 0, "payload": 0, "qdrant": 0}}
    batch: list[tuple[pathlib.Path, dict, dict]] = []
    t0 = time.time()

    def flush():
        nonlocal batch
        if not batch:
            return
        if client is None:
            stats["prepared"] += len(batch)
        else:
            process_batch(client, batch, fails, stats)
        batch = []

    paths: list[pathlib.Path]
    if retry is not None:
        paths = [pathlib.Path(f) for f in retry if pathlib.Path(f).exists()]
    else:
        paths = list(iter_records(products, sources))
    if args.limit:
        paths = paths[:args.limit]
    total_n = len(paths)
    t_start = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def _status(done: int, state: str = "running") -> None:
        el = max(time.time() - t0, 1e-9)
        rate = stats["read"] / el
        write_status(
            state=state, processed=done, total=total_n,
            read=stats["read"], skipped=stats["skipped"],
            upserted=stats["upserted"], invalid=stats["invalid"],
            failed=sum(stats["failed"].values()),
            rate_per_sec=round(rate, 2),
            eta_min=round((total_n - done) / rate / 60, 1) if rate > 0 else None,
            started_at=t_start)

    _status(0)

    # RESUME: existing points (same product_key+record_id+embed_version) were
    # skipped above, so a killed run continues exactly where it stopped.
    for i, path in enumerate(paths, 1):
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            stats["invalid"] += 1
            stats["failed"]["validation"] += 1
            fails.log(path, "validation", f"json: {exc}")
            continue
        stats["read"] += 1
        err = validate(rec)
        if err:
            stats["invalid"] += 1
            stats["failed"]["validation"] += 1
            fails.log(path, "validation", err, rec.get("record_id"))
            continue
        if (path.parent.name, rec["record_id"]) in skip:
            stats["skipped"] += 1
            continue
        try:
            norm = nz.normalize_record(rec)
        except Exception as exc:
            stats["invalid"] += 1
            stats["failed"]["validation"] += 1
            fails.log(path, "normalize", exc, rec.get("record_id"))
            continue
        batch.append((path, rec, norm))
        if len(batch) >= batch_size:
            flush()
            _status(i)
            if i % (batch_size * 10) == 0:
                print(f"[ingest] {i}/{len(paths)} read, "
                      f"upserted={stats['upserted']}, "
                      f"failed={sum(stats['failed'].values())}, "
                      f"{time.time() - t0:.0f}s", flush=True)
    flush()
    _status(total_n, state="done")
    fails.close()

    print("\n===== ingest report =====")
    for k in ("read", "invalid", "skipped", "prepared", "upserted"):
        print(f"  {k:<10} {stats[k]}")
    for k, v in stats["failed"].items():
        print(f"  failed-{k:<8} {v}")
    if client is not None:
        total = client.count(collection_name=config.QDRANT_COLLECTION).count
        print(f"  collection  {config.QDRANT_COLLECTION}: {total} points")
    print(f"  duration    {time.time() - t0:.0f}s")
    if any(stats["failed"].values()):
        print(f"  failures    -> {config.INGEST_FAILURES} (--retry-failed)")
    return 0 if not any(stats["failed"].values()) else 1


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--products", help="comma separated product keys")
    ap.add_argument("--sources", help="comma separated source names")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--batch", type=int)
    ap.add_argument("--recreate", action="store_true",
                    help="delete + recreate the collection first")
    ap.add_argument("--dry-run", action="store_true",
                    help="normalize + build texts only, no Qdrant writes")
    ap.add_argument("--retry-failed", action="store_true")
    raise SystemExit(run(ap.parse_args()))


if __name__ == "__main__":
    main()
