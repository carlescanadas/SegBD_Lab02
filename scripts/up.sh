#!/usr/bin/env bash
set -euo pipefail
umask 077
source "$(dirname "$0")/common.sh"
set_mode "${1:-}"
check_instance
LAB_RUN_ID="$(python3 scripts/evidence_host.py begin "$MODE")"
export LAB_RUN_ID
stage=startup
failed() {
  rc=$?
  trap - EXIT
  if [[ "$rc" -ne 0 ]]; then
    python3 scripts/evidence_host.py state "$MODE" "$stage" "$rc" || true
    bash scripts/collect.sh "$MODE" diagnostic || true
    python3 scripts/evidence_host.py manifest "$MODE" || true
    echo "Fallo en $stage. Diagnóstico conservado en evidence/$MODE/." >&2
  fi
  exit "$rc"
}
trap failed EXIT
bash scripts/stop.sh "$MODE"
other=secure
[[ "$MODE" == secure ]] && other=vulnerable
bash scripts/stop.sh "$other"
# Compose resuelve .env; no se ejecuta el contenido de ese archivo como shell.
stage=compose-validation
dc config --quiet
stage=database-start
dc up -d postgres mysql 2>&1 | python3 scripts/redact_logs.py --stream "evidence/$MODE/startup.log"
stage=tools-build
dc --profile tools build tools 2>&1 | python3 scripts/redact_logs.py --stream "evidence/$MODE/build.log"
stage=bootstrap
dc --profile tools run --rm --no-deps -e MODE="$MODE" -e LAB_RUN_ID="$LAB_RUN_ID" tools /app/bootstrap.py 2>&1 | python3 scripts/redact_logs.py --stream "evidence/$MODE/bootstrap.log"
python3 scripts/evidence_host.py state "$MODE" prepared 0
printf 'Servicios preparados (%s). Ensayo: %s\n' "$MODE" "$LAB_RUN_ID"
