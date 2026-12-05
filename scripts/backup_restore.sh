#!/usr/bin/env bash
set -euo pipefail
umask 077
source "$(dirname "$0")/common.sh"
set_mode secure
check_instance
LAB_RUN_ID="$(python3 scripts/evidence_host.py id secure)"
LAB_BACKUP_ID="$(python3 -c 'from datetime import datetime,timezone;import secrets;print(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")+"_"+secrets.token_hex(3))')"
export LAB_RUN_ID LAB_BACKUP_ID
mkdir -p backups evidence/secure
chmod 700 backups
stage=backup
errors="$(mktemp)"
operation_started="$(python3 -c 'from datetime import datetime,timezone;print(datetime.now(timezone.utc).isoformat())')"
finish() {
  rc=$?
  trap - EXIT
  python3 scripts/redact_logs.py "$errors" evidence/secure/backup-errors.log || true
  cat evidence/secure/backup-errors.log >&2 || true
  rm -f "$errors"
  python3 - "$LAB_RUN_ID" "$LAB_BACKUP_ID" "$operation_started" "$stage" "$rc" <<'PY'
import json,sys
from pathlib import Path
from datetime import datetime,timezone
run,backup_id,started,stage,rc=sys.argv[1:]
finished=datetime.now(timezone.utc)
payload={'run_id':run,'backup_id':backup_id,'started_at':started,'finished_at':finished.isoformat(),'last_stage':stage,
         'duration_seconds':round((finished-datetime.fromisoformat(started)).total_seconds(),3),'exit_code':int(rc)}
Path('evidence/secure/recovery-operation.json').write_text(json.dumps(payload,indent=2)+'\n')
if int(rc):
    target=Path('evidence/secure/recovery.json')
    previous=json.loads(target.read_text()) if target.exists() else {}
    previous.update(run_id=run,backup_id=backup_id,status='FAIL',stage=stage,exit_code=int(rc),
                    detail='Falló la operación; consulte backup-errors.log, backup-console.log y los logs de servicios.')
    target.write_text(json.dumps(previous,indent=2)+'\n')
PY
  bash scripts/collect.sh secure diagnostic || true
  python3 scripts/evidence_host.py state secure "recovery-$stage" "$rc" || true
  python3 scripts/evidence_host.py manifest secure || true
  exit "$rc"
}
trap finish EXIT
python3 - "$LAB_RUN_ID" "$LAB_BACKUP_ID" <<'PYRUN'
import json,sys
from pathlib import Path
Path('evidence/secure/recovery.json').write_text(json.dumps({'run_id':sys.argv[1], 'backup_id':sys.argv[2], 'status':'RUNNING', 'checks':{}},indent=2)+'\n')
PYRUN
# Solo bases sintéticas del proyecto aislado. No se toca la BD original al restaurar.
dc exec -T -u postgres postgres pg_dump -U postgres -d tienda -Fc > backups/postgresql.dump 2>> "$errors"
dc exec -T mysql sh -c 'MYSQL_PWD="$(cat /run/secrets/mysql_admin)" mysqldump -uroot --single-transaction --set-gtid-purged=OFF tienda' > backups/mysql.sql 2>> "$errors"
chmod 600 backups/postgresql.dump backups/mysql.sql
python3 - "$LAB_RUN_ID" "$LAB_BACKUP_ID" <<'PY'
from pathlib import Path
from datetime import datetime,timezone
import json,hashlib,sys
files={p.name:{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in (Path('backups/postgresql.dump'),Path('backups/mysql.sql'))}
if any(x['bytes']==0 for x in files.values()):raise SystemExit('Backup vacío')
Path('evidence/secure/backup-manifest.json').write_text(json.dumps({'run_id':sys.argv[1],'backup_id':sys.argv[2],'timestamp':datetime.now(timezone.utc).isoformat(),'files':files},indent=2)+'\n')
PY
stage=restore
dc exec -T -u postgres postgres sh -c 'dropdb --if-exists -U postgres tienda_restore && createdb -U postgres tienda_restore' 2>> "$errors"
dc exec -T -u postgres postgres pg_restore -U postgres -d tienda_restore --no-owner --no-acl --exit-on-error < backups/postgresql.dump 2>> "$errors"
dc exec -T mysql sh -c 'MYSQL_PWD="$(cat /run/secrets/mysql_admin)" mysql -uroot -e "DROP DATABASE IF EXISTS tienda_restore; CREATE DATABASE tienda_restore"' 2>> "$errors"
dc exec -T mysql sh -c 'MYSQL_PWD="$(cat /run/secrets/mysql_admin)" mysql -uroot tienda_restore' < backups/mysql.sql 2>> "$errors"
stage=verification
dc --profile tools run --rm --no-deps -e MODE=secure -e LAB_RUN_ID="$LAB_RUN_ID" -e LAB_BACKUP_ID="$LAB_BACKUP_ID" tools /app/restore_verify.py 2>&1 | python3 scripts/redact_logs.py --stream evidence/secure/backup-console.log
stage=complete
