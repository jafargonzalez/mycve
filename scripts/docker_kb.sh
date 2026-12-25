#!/usr/bin/env bash
# ساخت پایگاه دانش یک‌باره در کانتینر:
#   ۱) اگر رکوردهای مجموعه ساخته نشده‌اند، از cache خام (data/raw) ساخته می‌شوند
#   ۲) رکوردها در Qdrant ایندکس می‌شوند (idempotent؛ رکوردهای موجود رد می‌شوند)
set -euo pipefail

if [ -z "$(find data/vulnerability_dataset -name '*.json' -print -quit 2>/dev/null)" ]; then
  echo "[kb] no dataset records found -> building them from data/raw"
  python -m kb.build_records
fi

python -m kb.ingest_qdrant "$@"