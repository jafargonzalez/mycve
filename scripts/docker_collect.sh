#!/usr/bin/env bash
# جمع‌آوری کامل داده از منابع عمومی (نیازمند شبکه). فقط یک بار لازم است؛
# پاسخ‌های خام در data/raw و رکوردها در data/vulnerability_dataset کش می‌شوند.
set -euo pipefail

python -m kb.collect_nvd
python -m kb.collect_kev
python -m kb.collect_ubuntu
python -m kb.build_records
python -m kb.collect_cveorg
python -m kb.collect_ghsa
python -m kb.collect_gitlab
python -m kb.collect_vendor
python -m kb.collect_advisories
python -m kb.collect_cert
python -m kb.collect_distros
python -m kb.collect_exploits