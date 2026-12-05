"""Resumen real que rechaza evidencias incompletas, fallidas o de otra ejecución."""
import hashlib
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def read(mode,name):
    path = ROOT/'evidence'/mode/name
    if not path.is_file(): raise SystemExit('Falta '+str(path)+': ejecute el escenario completo')
    return json.loads(path.read_text())
for mode,expected in [('vulnerable',8),('secure',13)]:
    metadata = read(mode,'metadata.json')
    summary = read(mode,'summary.json')
    host = read(mode,'host_checks.json')
    if len({x['run_id'] for x in (metadata,summary,host)})!=1:
        raise SystemExit('Evidencias mezcladas: '+mode)
    if metadata.get('exit_code')!=0:
        raise SystemExit('La última etapa falló o no terminó: '+mode)
    if summary['failed'] or host['failed'] or summary['passed']!=expected:
        raise SystemExit('Hay casos fallidos o incompletos: '+mode)
    manifest = ROOT/'evidence'/mode/'files.sha256'
    if not manifest.exists(): raise SystemExit('Falta manifiesto de integridad: '+mode)
    for line in manifest.read_text().splitlines():
        digest,name = line.split('  ',1)
        path = ROOT/'evidence'/mode/name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
            raise SystemExit('Manifiesto no coincide: '+mode+'/'+name)
    print(mode+':',summary['passed'],'PASS; host',host['passed'],'PASS; run_id='+metadata['run_id'])
recovery = read('secure','recovery.json')
backups = read('secure','backup-manifest.json')
metadata = read('secure','metadata.json')
operation = read('secure','recovery-operation.json')
if operation.get('exit_code')!=0 or operation.get('last_stage')!='complete':
    raise SystemExit('La última operación de restauración no terminó correctamente')
if metadata.get('phase')!='recovery-complete':
    raise SystemExit('La última etapa del escenario protegido no completó la recuperación')
if len({x.get('backup_id') for x in (operation,recovery,backups)})!=1 or not operation.get('backup_id'):
    raise SystemExit('Se mezclan distintos intentos de respaldo')
if recovery['status']!='PASS' or len(recovery.get('checks',{}))!=4:
    raise SystemExit('Restauración no acreditada')
if len({x['run_id'] for x in (recovery,backups,metadata,operation)})!=1:
    raise SystemExit('La restauración pertenece a otro ensayo')
print('Restauración PASS: PostgreSQL y MySQL, cuatro tablas con recuento y SHA-256 coincidentes.')
print('Estos resultados no sustituyen las capturas comentadas ni una revisión del informe.')
