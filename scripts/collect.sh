#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
set_mode "${1:-}"
verify="${2:-diagnostic}"
out="evidence/$MODE"
mkdir -p "$out"
work="$(mktemp -d)"
cleanup() { rm -f "$work"/*; rmdir "$work"; }
trap cleanup EXIT
# Se conservan incluso ante un fallo de bootstrap o de las pruebas.
dc ps > "$out/compose-status.txt" 2>&1 || true
dc logs --no-color --tail=500 postgres > "$work/postgres.log" 2>&1 || true
dc logs --no-color --tail=500 mysql > "$work/mysql.log" 2>&1 || true
dc exec -T mysql sh -c 'tail -n 500 /var/lib/mysql/general.log' > "$work/mysql-general.log" 2>&1 || true
dc exec -T mysql sh -c 'tail -n 200 /var/lib/mysql/slow.log' > "$work/mysql-slow.log" 2>&1 || true
for name in postgres.log mysql.log mysql-general.log mysql-slow.log; do
  python3 scripts/redact_logs.py "$work/$name" "$out/$name"
done
cat "$out/postgres.log" "$out/mysql.log" "$out/mysql-general.log" "$out/mysql-slow.log" > "$out/services.log"
if [[ "$verify" == verify ]]; then
  ids="$(dc ps -q postgres mysql)"
  if [[ -z "$ids" ]]; then echo 'No hay contenedores de BD para comprobar.' >&2; exit 1; fi
  # Los IDs proceden exclusivamente del proyecto de esta instalación.
  docker inspect $ids > "$work/containers.json"
  python3 - "$work/containers.json" > "$work/networks.txt" <<'PY'
import json,sys
from pathlib import Path
names=sorted({n for c in json.loads(Path(sys.argv[1]).read_text()) for n in c['NetworkSettings']['Networks']})
print('\n'.join(names))
PY
  networks="$(cat "$work/networks.txt")"
  if [[ -z "$networks" ]]; then echo 'Los contenedores no tienen redes.' >&2; exit 1; fi
  docker network inspect $networks > "$work/networks.json"
  python3 scripts/evidence_host.py check "$MODE" "$work/containers.json" "$work/networks.json"
fi
