"""Integración contra PostgreSQL y MySQL reales; ninguna excepción genérica cuenta como PASS."""
import socket
import sys
import time
import psycopg2
import pymysql
from common import pg, pg_kwargs, mysql, SECURE, MODE, secret
from evidence import RUN_ID, MARKER, utc_now, write_json, redact
from negative_checks import (pg_password_denial, mysql_password_denial,
                             pg_plaintext_denial, pg_ca_denial, pg_hostname_denial)
import vulnerable
import seguro

CASES = []

def check(code, description, expected, fn):
    started = time.monotonic()
    record = {'id':code, 'description':description, 'expected':expected,
              'started_at':utc_now()}
    try:
        record.update(status='PASS', observed=fn())
    except Exception as exc:
        record.update(status='FAIL', error_type=type(exc).__name__,
                      error=redact(exc), sqlstate=getattr(exc, 'pgcode', None))
    record['duration_ms'] = round((time.monotonic()-started)*1000, 3)
    record['finished_at'] = utc_now()
    CASES.append(record)
    print(record['status'], code, description, flush=True)
    if record['status'] == 'FAIL':
        print('  ', record['error_type'], record['error'], flush=True)

def connection(db):
    return (pg if db=='pg' else mysql)('app' if SECURE else 'root')

def check_crud(db):
    conn = connection(db)
    pk = None
    def read_new_connection(query):
        reader = connection(db)
        try:
            with reader.cursor() as c:
                c.execute(query,(pk,))
                return c.fetchone()[0]
        finally:
            reader.close()
    try:
        with conn.cursor() as c:
            if db=='pg':
                c.execute('INSERT INTO notas(mensaje,prioridad) VALUES(%s,%s) RETURNING id',('CRUD temporal',2))
                pk = c.fetchone()[0]
            else:
                c.execute('INSERT INTO notas(mensaje,prioridad) VALUES(%s,%s)',('CRUD temporal',2))
                pk = c.lastrowid
        conn.commit()
        first = read_new_connection('SELECT prioridad FROM notas WHERE id=%s')
        assert first==2
        with conn.cursor() as c:
            c.execute('UPDATE notas SET prioridad=%s WHERE id=%s',(3,pk))
        conn.commit()
        changed = read_new_connection('SELECT prioridad FROM notas WHERE id=%s')
        assert changed==3
        with conn.cursor() as c:
            c.execute('DELETE FROM notas WHERE id=%s',(pk,))
        conn.commit()
        remaining = read_new_connection('SELECT COUNT(*) FROM notas WHERE id=%s')
        assert remaining==0
        return {'create':True,'read':True,'update':True,'delete':True,
                'read_back_after_insert':first,'read_back_after_update':changed,
                'remaining_rows_after_delete':remaining,'fresh_connection_checks':True}
    finally:
        if pk is not None:
            conn.rollback()
            with conn.cursor() as c:
                c.execute('DELETE FROM notas WHERE id=%s',(pk,))
            conn.commit()
        conn.close()

def check_select(db):
    conn = connection(db)
    try:
        payload = "inexistente' OR '1'='1' -- "
        fn = seguro.select_users if SECURE else vulnerable.select_users
        control = fn(conn,'ana')
        assert len(control)==1 and control[0][1]=='ana'
        rows = fn(conn,payload)
        assert len(rows)==(0 if SECURE else 3), (db,len(rows))
        return {'payload':payload,'legitimate_rows':1,'rows_returned':len(rows),
                'injection_executed':not SECURE}
    finally:
        conn.close()

def check_insert(db):
    conn = connection(db)
    extra = 'extra_' + RUN_ID
    message = 'control_' + RUN_ID
    literal = "literal' -- " + RUN_ID
    payload = "1), ('" + extra + "',99) -- "
    try:
        with conn.cursor() as c:
            c.execute('SELECT COUNT(*) FROM notas WHERE mensaje=%s',(extra,))
            before = c.fetchone()[0]
        if SECURE:
            try:
                seguro.insert_note(conn,message,payload)
            except ValueError:
                pass
            else:
                raise AssertionError('La prioridad aceptó la inyección')
            # Un apóstrofo legítimo se conserva como dato, sin alterar la sentencia.
            seguro.insert_note(conn,literal,3)
            with conn.cursor() as c:
                c.execute('SELECT prioridad FROM notas WHERE mensaje=%s',(literal,))
                assert c.fetchone()[0]==3
        else:
            vulnerable.insert_note(conn,message,payload)
        with conn.cursor() as c:
            c.execute('SELECT COUNT(*) FROM notas WHERE mensaje=%s',(extra,))
            after = c.fetchone()[0]
        assert after-before == (0 if SECURE else 1), after-before
        return {'payload':payload,'extra_rows_before':before,'extra_rows_after':after,
                'extra_rows_delta':after-before,'payload_rejected':SECURE,
                'quoted_literal_stored':SECURE}
    finally:
        conn.rollback()
        with conn.cursor() as c:
            c.execute('DELETE FROM notas WHERE mensaje IN (%s,%s,%s)',(extra,message,literal))
        conn.commit()
        conn.close()

def deny_pg(kwargs, classifier):
    try:
        conn = psycopg2.connect(**kwargs)
    except psycopg2.OperationalError as exc:
        if not classifier(exc):
            raise AssertionError('El fallo no acredita la denegación esperada: '+redact(exc)) from exc
        return {'error_type':type(exc).__name__, 'sqlstate':exc.pgcode,
                'message':redact(exc)}
    else:
        conn.close()
        raise AssertionError('Se aceptó una conexión que debía rechazarse')

def positive_control(connect):
    conn = connect()
    try:
        with conn.cursor() as c:
            c.execute('SELECT 1')
            assert c.fetchone()[0]==1
    finally:
        conn.close()

def check_anon_pg():
    valid = pg('root')
    try:
        with valid.cursor() as c:
            c.execute('SELECT COUNT(*) FROM usuarios')
            assert c.fetchone()[0]==3
    finally:
        valid.close()
    if not SECURE:
        return {'privileged_passwordless_access':True,'rows':3}
    values = pg_kwargs('root')
    values['password'] = ''
    rejection = deny_pg(values,pg_password_denial)
    positive_control(lambda:pg('root'))
    return {'privileged_passwordless_access':False,'denial':rejection,
            'authenticated_controls_before_after':True}

def check_anon_mysql():
    valid = mysql('root')
    try:
        with valid.cursor() as c:
            c.execute('SELECT COUNT(*) FROM usuarios')
            assert c.fetchone()[0]==3
    finally:
        valid.close()
    if not SECURE:
        return {'root_empty_password':True,'rows':3}
    try:
        conn = mysql('root',password_override='')
    except pymysql.err.OperationalError as exc:
        if not mysql_password_denial(exc):
            raise AssertionError('No es denegación de autenticación: '+redact(exc)) from exc
        positive_control(lambda:mysql('root'))
        return {'root_empty_password':False,'errno':exc.args[0],'message':redact(exc),
                'authenticated_controls_before_after':True}
    else:
        conn.close()
        raise AssertionError('MySQL aceptó root sin contraseña')

def forbidden_table_absent(engine):
    conn = (pg if engine=='pg' else mysql)('root')
    try:
        with conn.cursor() as c:
            c.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=%s AND table_name=%s",
                      ('public' if engine=='pg' else 'tienda','prueba_prohibida'))
            assert c.fetchone()[0]==0, 'Existe una tabla prohibida de un intento anterior'
    finally:
        conn.close()

def check_role_pg():
    forbidden_table_absent('pg')
    conn = pg('app')
    try:
        with conn.cursor() as c:
            c.execute('SELECT current_user,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=current_user')
            role = c.fetchone()
            assert role[0]=='app_lab' and not any(role[1:]), role
            c.execute('SELECT COUNT(*) FROM usuarios')
            assert c.fetchone()[0]==3
            try:
                c.execute('CREATE TABLE prueba_prohibida(id integer)')
            except psycopg2.errors.InsufficientPrivilege as exc:
                conn.rollback()
                forbidden_table_absent('pg')
                return {'table_absent_after_denial':True,'identity':role[0],'administrative_flags':list(role[1:]),
                        'select_allowed':True,'create_table_denied':True,'sqlstate':exc.pgcode}
        conn.rollback()  # Deshace también el CREATE si la defensa falló.
        raise AssertionError('El rol app pudo crear tablas')
    finally:
        conn.close()

def check_role_mysql():
    forbidden_table_absent('my')
    conn = mysql('app')
    try:
        with conn.cursor() as c:
            c.execute('SELECT CURRENT_USER()')
            identity = c.fetchone()[0]
            assert identity.startswith('app_lab@')
            c.execute('SHOW GRANTS')
            grants = [row[0] for row in c.fetchall()]
            assert not any('ALL PRIVILEGES' in g or 'WITH GRANT OPTION' in g for g in grants)
            c.execute('SELECT COUNT(*) FROM usuarios')
            assert c.fetchone()[0]==3
            try:
                c.execute('CREATE TABLE prueba_prohibida(id integer)')
            except pymysql.err.OperationalError as exc:
                assert exc.args[0] in (1044,1142,1227), exc.args[0]
                forbidden_table_absent('my')
                return {'table_absent_after_denial':True,'identity':identity,'grants':grants,'select_allowed':True,
                        'create_table_denied':True,'errno':exc.args[0]}
        raise AssertionError('El rol MySQL app pudo crear tablas')
    finally:
        conn.close()

def check_tls_pg():
    conn = pg('app')
    try:
        with conn.cursor() as c:
            c.execute('SELECT ssl,version,cipher,bits FROM pg_stat_ssl WHERE pid=pg_backend_pid()')
            ssl,version,cipher,bits = c.fetchone()
            assert ssl is True
    finally:
        conn.close()
    plain = pg_kwargs('app',ssl=False)
    no_tls = deny_pg(plain,pg_plaintext_denial)
    foreign = pg_kwargs('app')
    foreign['sslrootcert'] = '/certs/untrusted-ca.crt'
    wrong_ca = deny_pg(foreign,pg_ca_denial)
    different_name = pg_kwargs('app')
    different_name.update(host='nombre-incorrecto.invalid',hostaddr=socket.gethostbyname('postgres'))
    wrong_name = deny_pg(different_name,pg_hostname_denial)
    positive_control(lambda:pg('app'))
    return {'sslmode':'verify-full','tls_negotiated':True,'authenticated_controls_before_after':True,'version':version,
            'cipher':cipher,'bits':bits,'plaintext_denial':no_tls,
            'untrusted_ca_denial':wrong_ca,'hostname_denial':wrong_name}

def check_pgcrypto():
    conn = pg('root')
    try:
        with conn.cursor() as c:
            c.execute('SELECT email_enc FROM usuarios WHERE nombre=%s',('ana',))
            raw = bytes(c.fetchone()[0])
            assert b'ana@example.invalid' not in raw
            c.execute('SELECT pgp_sym_decrypt(email_enc,%s) FROM usuarios WHERE nombre=%s',(secret('field_key'),'ana'))
            assert c.fetchone()[0]=='ana@example.invalid'
            try:
                c.execute('SELECT pgp_sym_decrypt(email_enc,%s) FROM usuarios WHERE nombre=%s',('clave_erronea_sintetica','ana'))
            except psycopg2.Error as exc:
                assert exc.pgcode=='39000' and 'wrong key or corrupt data' in str(exc).lower(), redact(exc)
                conn.rollback()
                return {'column_type':'bytea','ciphertext_prefix_hex':raw[:20].hex(),
                        'plaintext_not_in_ciphertext':True,'roundtrip':True,
                        'wrong_key_rejected':True,'wrong_key_sqlstate':exc.pgcode}
            raise AssertionError('El descifrado aceptó una clave incorrecta')
    finally:
        conn.close()

def check_logs():
    p = pg('root')
    m = mysql('root')
    try:
        with p.cursor() as c:
            c.execute('SHOW log_connections')
            pglog = c.fetchone()[0]
            c.execute('SELECT pg_sleep(1.05) /* '+MARKER+' */')
        with m.cursor() as c:
            c.execute("SHOW VARIABLES LIKE 'general_log'")
            general = c.fetchone()[1]
            c.execute("SHOW VARIABLES LIKE 'slow_query_log'")
            slow = c.fetchone()[1]
            c.execute('SELECT SLEEP(0.2) /* '+MARKER+' */')
        assert pglog=='on' and general.upper()=='ON' and slow.upper()=='ON'
        return {'pg_log_connections':pglog,'mysql_general_log':general,
                'mysql_slow_log':slow,'audit_marker':MARKER,
                'event_presence_evidence':'host_checks.json (se verifica después de recoger logs)'}
    finally:
        p.close()
        m.close()

def main():
    CASES.clear()
    started_at = utc_now()
    for db,label in (('pg','PG'),('my','MY')):
        check('F1-'+label,label+': CRUD legítimo','CRUD correcto',lambda db=db:check_crud(db))
    for kind,fn in (('SELECT',check_select),('INSERT',check_insert)):
        for db,label in (('pg','PG'),('my','MY')):
            check('F2-'+label+'-'+kind,'SQLi '+kind+' '+label,
                  'efecto de inyección en V; entrada controlada en S',lambda db=db,fn=fn:fn(db))
    check('F2-PG-AUTH','PG: postgres sin contraseña','permitido V; error de autenticación S',check_anon_pg)
    check('F2-MY-AUTH','MySQL: root sin contraseña','permitido V; errno 1045 S',check_anon_mysql)
    if SECURE:
        check('F3-PG-RBAC','PostgreSQL: identidad y privilegios mínimos','DML permitido; DDL denegado',check_role_pg)
        check('F3-MY-RBAC','MySQL: identidad y privilegios mínimos','DML permitido; DDL denegado',check_role_mysql)
        check('F4-PG-TLS','PG: TLS, CA y nombre verificados','TLS válido; tres conexiones inseguras rechazadas',check_tls_pg)
        check('F4-LOGS','Configuración y generación de evento auditable','logs activos y marcador enviado',check_logs)
        check('F5-PGCRYPTO','PG: campo cifrado y prueba de claves','roundtrip y clave incorrecta rechazada',check_pgcrypto)
    result = {'schema_version':2,'mode':MODE,'run_id':RUN_ID,'started_at':started_at,
              'finished_at':utc_now(),'execution':'real_database_integration',
              'passed':sum(c['status']=='PASS' for c in CASES),
              'failed':sum(c['status']=='FAIL' for c in CASES),'cases':CASES}
    write_json('summary.json',result)
    print('Resultado',MODE,':',result['passed'],'PASS y',result['failed'],'FAIL',flush=True)
    return int(result['failed']>0)

if __name__=='__main__':
    sys.exit(main())
