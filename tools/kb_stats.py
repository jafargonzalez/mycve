# -*- coding: utf-8 -*-
"""آمار پایگاه دانش برای DATA.md (Qdrant + مجموعهٔ رکوردها روی دیسک).

اجرا:
    python tools/kb_stats.py              # -> data/kb_stats.json + خلاصه در خروجی
    python tools/kb_stats.py --no-text    # بدون خواندن فایل‌های رکورد (سریع‌تر)

خروجی JSON ساختار ثابتی دارد تا اعداد مستندات با همین اسکریپت بازتولید شوند.
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import statistics
import sys

from qdrant_client import QdrantClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import config  # noqa: E402


def percentile(sorted_values: list[int], q: float) -> int:
    """صدک خطی روی فهرست مرتب (بدون numpy)."""
    if not sorted_values:
        return 0
    pos = (len(sorted_values) - 1) * q
    low = int(pos)
    high = min(low + 1, len(sorted_values) - 1)
    return int(round(sorted_values[low] * (high - pos) + sorted_values[high] * (pos - low)))


def collection_stats() -> dict:
    """آمار payload کالکشن: منابع، محصول‌ها، شدت، بازه، KEV، تاریخ‌ها."""
    client = QdrantClient(url=config.QDRANT_URL, timeout=60)
    info = client.get_collection(config.QDRANT_COLLECTION)
    out: dict = {
        "collection": config.QDRANT_COLLECTION,
        "points": info.points_count,
        "dense_model": config.DENSE_MODEL,
        "dense_dim": config.DENSE_DIM,
        "sparse_model": config.SPARSE_MODEL,
        "embed_version": config.EMBED_VERSION,
    }

    sources: collections.Counter = collections.Counter()
    products: collections.Counter = collections.Counter()
    severity: collections.Counter = collections.Counter()
    source_types: collections.Counter = collections.Counter()
    cves: set[str] = set()
    dates: list[str] = []
    kev = 0
    exploit = 0
    with_range = 0
    no_range = 0
    per_source_no_range: collections.Counter = collections.Counter()

    offset = None
    while True:
        points, offset = client.scroll(collection_name=config.QDRANT_COLLECTION,
                                       limit=1000, offset=offset,
                                       with_payload=True, with_vectors=False)
        for point in points:
            payload = point.payload or {}
            source = payload.get("source_name") or "?"
            sources[source] += 1
            source_types[payload.get("source_type") or "?"] += 1
            products[payload.get("product_key") or "?"] += 1
            cve = payload.get("cve_id")
            if cve:
                cves.add(cve)
            severity[str(payload.get("severity") or "none")] += 1
            if payload.get("known_exploited") or payload.get("cisa_kev"):
                kev += 1
            if payload.get("exploit_available"):
                exploit += 1
            if payload.get("affected_ranges"):
                with_range += 1
            else:
                no_range += 1
                per_source_no_range[source] += 1
            published = payload.get("published_at")
            if published:
                dates.append(str(published)[:10])
        if offset is None:
            break

    out["unique_cves"] = len(cves)
    out["sources"] = dict(sources.most_common())
    out["source_types"] = dict(source_types.most_common())
    out["products"] = dict(products.most_common())
    out["severity"] = dict(severity.most_common())
    out["records_with_affected_ranges"] = with_range
    out["records_without_affected_ranges"] = no_range
    out["records_without_ranges_pct"] = round(100.0 * no_range / max(1, with_range + no_range), 1)
    out["records_without_ranges_by_source"] = dict(per_source_no_range.most_common())
    out["known_exploited_records"] = kev
    out["exploit_available_records"] = exploit
    if dates:
        dates.sort()
        out["published_at_min"] = dates[0]
        out["published_at_max"] = dates[-1]
    return out


def text_stats() -> dict:
    """توزیع اندازهٔ متن‌های بازیابی (همان متنی که در ingest ساخته و embed می‌شود)."""
    from kb import normalize as nz
    from kb import texts as tx

    dense_lengths: list[int] = []
    sparse_lengths: list[int] = []
    at_budget = 0
    missing_description = 0
    total = 0
    for path in config.DATASET_DIR.rglob("*.json"):
        if path.name in ("source_manifest.json", "records.jsonl"):
            continue
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(rec, dict) or "record_id" not in rec:
                continue
            norm = nz.normalize_record(rec)
            dense = tx.build_dense_text(rec, norm)
            sparse = tx.build_sparse_text(rec, norm)
        except Exception:  # noqa: BLE001 - فایل خراب در آمار شمرده نمی‌شود
            continue
        total += 1
        dense_lengths.append(len(dense))
        sparse_lengths.append(len(sparse))
        if len(dense) >= tx._DENSE_BUDGET:  # noqa: SLF001 - سقف ثابت طراحی
            at_budget += 1
        if not str((rec.get("vulnerability") or {}).get("description") or "").strip():
            missing_description += 1
    dense_lengths.sort()
    sparse_lengths.sort()
    return {
        "records_on_disk": total,
        "dense_text_chars": {
            "min": dense_lengths[0] if dense_lengths else 0,
            "p25": percentile(dense_lengths, 0.25),
            "median": int(statistics.median(dense_lengths)) if dense_lengths else 0,
            "p75": percentile(dense_lengths, 0.75),
            "p95": percentile(dense_lengths, 0.95),
            "max": dense_lengths[-1] if dense_lengths else 0,
            "mean": round(statistics.mean(dense_lengths), 1) if dense_lengths else 0,
            "at_budget_1700": at_budget,
            "at_budget_pct": round(100.0 * at_budget / max(1, len(dense_lengths)), 1),
        },
        "sparse_text_chars": {
            "min": sparse_lengths[0] if sparse_lengths else 0,
            "median": int(statistics.median(sparse_lengths)) if sparse_lengths else 0,
            "p95": percentile(sparse_lengths, 0.95),
            "max": sparse_lengths[-1] if sparse_lengths else 0,
            "mean": round(statistics.mean(sparse_lengths), 1) if sparse_lengths else 0,
        },
        "records_without_description": missing_description,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="آمار پایگاه دانش -> data/kb_stats.json")
    parser.add_argument("--no-text", action="store_true",
                        help="خواندن فایل‌های رکورد (توزیع اندازهٔ متن) انجام نشود")
    parser.add_argument("--out", default=str(ROOT / "data" / "kb_stats.json"))
    args = parser.parse_args(argv)

    out = collection_stats()
    if not args.no_text:
        out.update(text_stats())

    pathlib.Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=1),
                                      encoding="utf-8")
    print(f"points={out['points']} unique_cves={out['unique_cves']} "
          f"sources={len(out['sources'])} products={len(out['products'])} "
          f"no_range={out['records_without_affected_ranges']} "
          f"({out['records_without_ranges_pct']}%) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
