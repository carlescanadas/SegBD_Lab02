#!/usr/bin/env bash
set -euo pipefail
umask 077
source "$(dirname "$0")/common.sh"
set_mode "${1:-}"
check_instance
LAB_RUN_ID="$(python3 scripts/evidence_host.py begin "$MODE" --reuse)"
export LAB_RUN_ID
result=0
dc --profile tools run --rm --no-deps -e MODE="$MODE" -e LAB_RUN_ID="$LAB_RUN_ID" tools /app/test_suite.py 2>&1 | python3 scripts/redact_logs.py --stream "evidence/$MODE/test-console.log" || result=$?
# Un fallo de suite no impide conservar diagnóstico ni los controles del host.
bash scripts/collect.sh "$MODE" verify || result=1
python3 scripts/evidence_host.py state "$MODE" tested "$result"
python3 scripts/evidence_host.py manifest "$MODE"
printf 'Evidencias y estado real: evidence/%s/ (run_id=%s).\n' "$MODE" "$LAB_RUN_ID"
exit "$result"
