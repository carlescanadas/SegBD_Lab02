"""Compara datos originales y restaurados; no modifica la base origen."""
import hashlib
import json
import os
import sys
import time
from common import pg, mysql
from evidence import RUN_ID, utc_now, write_json, redact

TABLES = ('usuarios','notas')

def table_hash(conn,table):
    if table not in TABLES:
        raise ValueError('Tabla fuera del alcance')
    with conn.cursor() as c:
        c.execute('SELECT * FROM '+table+' ORDER BY id')
        rows = c.fetchall()
    normalized = [[bytes(v).hex() if isinstance(v,(bytes,bytearray,memoryview)) else v for v in row] for row in rows]
    encoded = json.dumps(normalized,ensure_ascii=False,separators=(',',':'),default=str).encode('utf-8')
    return len(rows),hashlib.sha256(encoded).hexdigest()

def main():
    report = {'schema_version':2,'run_id':RUN_ID,'backup_id':os.environ.get('LAB_BACKUP_ID','manual'),'started_at':utc_now(),'status':'FAIL','checks':{},
              'scope':'Restauración local aislada de datos; no incluye recuperación de roles, ACL ni pérdida del host.'}
    started = time.monotonic()
    try:
        for engine,connect in [('postgresql',pg),('mysql',mysql)]:
            original = connect('root','tienda')
            try:
                restored = connect('root','tienda_restore')
                try:
                    for table in TABLES:
                        count,sha = table_hash(original,table)
                        count_restored,restored_sha = table_hash(restored,table)
                        report['checks'][engine+'.'+table] = {'count':count,'count_restored':count_restored,
                            'sha256':sha,'sha256_restored':restored_sha,
                            'same_count':count==count_restored,'same_sha256':sha==restored_sha}
                finally:
                    restored.close()
            finally:
                original.close()
        assert len(report['checks'])==4 and all(c['same_count'] and c['same_sha256'] for c in report['checks'].values())
        report['status'] = 'PASS'
    except Exception as exc:
        report.update(error_type=type(exc).__name__,error=redact(exc))
    report.update(finished_at=utc_now(),verification_duration_seconds=round(time.monotonic()-started,3))
    write_json('recovery.json',report)
    print('Recuperación:',report['status'],'(PostgreSQL y MySQL, 4 tablas).',flush=True)
    return int(report['status']!='PASS')
if __name__=='__main__':
    sys.exit(main())
