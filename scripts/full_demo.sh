#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
echo 'Laboratorio SQL: exclusivamente datos sintéticos; no usar fuera de esta instalación.'
bash scripts/setup.sh
python3 -m unittest discover -s tests -v
bash scripts/up.sh vulnerable
bash scripts/test.sh vulnerable
bash scripts/stop.sh vulnerable
bash scripts/up.sh secure
bash scripts/test.sh secure
bash scripts/backup_restore.sh
python3 scripts/report.py
echo 'Ensayo completo. Evidencias: evidence/ (NO subir logs crudos sin revisarlos).'
echo 'El escenario seguro permanece activo; make down para detenerlo.'
