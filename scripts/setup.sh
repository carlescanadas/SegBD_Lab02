#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
bash scripts/doctor.sh
python3 scripts/setup.py
mkdir -p evidence/vulnerable evidence/secure backups
chmod 700 evidence backups
