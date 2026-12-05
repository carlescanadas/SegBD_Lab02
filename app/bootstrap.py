"""Inicializa tablas y datos sintéticos sin borrar registros existentes."""
import os
from pathlib import Path
import sys
import time
import psycopg2
import pymysql
from common import pg,mysql,secret,SECURE,MODE

def wait(func):
    last=None
    for n in range(90):
        try: return func()
        except (psycopg2.OperationalError,pymysql.err.OperationalError) as exc:
            last=type(exc).__name__
            if n%10==0:print('Esperando motores:',last,'intento',n+1,flush=True)
            time.sleep(2)
    raise RuntimeError('No se iniciaron las BBDD: '+str(last))

def setup_pg():
    conn=wait(lambda: pg())
    conn.autocommit=True
    with conn.cursor() as c:
        if SECURE:
            c.execute("SET password_encryption='scram-sha-256'")
            c.execute(Path('/app/sql/init_postgres.sql').read_text())
            for name,email in [('ana','ana@example.invalid'),('bea','bea@example.invalid'),('carlos','carlos@example.invalid')]:
                c.execute('INSERT INTO usuarios(nombre,email_enc) VALUES(%s,pgp_sym_encrypt(%s,%s)) ON CONFLICT (nombre) DO NOTHING',(name,email,secret('field_key')))
        else:
            c.execute(Path('/app/sql/init_postgres_vulnerable.sql').read_text())
            c.executemany('INSERT INTO usuarios(nombre,email) VALUES(%s,%s) ON CONFLICT (nombre) DO NOTHING',[(name,name+'@example.invalid') for name in ('ana','bea','carlos')])
        if SECURE:
            c.execute("SELECT 1 FROM pg_roles WHERE rolname='app_lab'")
            if c.fetchone(): c.execute('ALTER ROLE app_lab LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %s',(secret('pg_app'),))
            else: c.execute('CREATE ROLE app_lab LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %s',(secret('pg_app'),))
            c.execute('REVOKE CREATE ON SCHEMA public FROM PUBLIC')
            c.execute('REVOKE TEMPORARY ON DATABASE tienda FROM PUBLIC')
            c.execute('REVOKE ALL ON SCHEMA public FROM app_lab')
            c.execute('GRANT CONNECT ON DATABASE tienda TO app_lab')
            c.execute('GRANT USAGE ON SCHEMA public TO app_lab')
            c.execute('REVOKE ALL ON usuarios,notas FROM app_lab')
            c.execute('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM app_lab')
            c.execute('GRANT SELECT,INSERT,UPDATE,DELETE ON usuarios,notas TO app_lab')
            c.execute('GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO app_lab')
    conn.close()

def setup_mysql():
    con=wait(lambda: mysql())
    with con.cursor() as c:
        for statement in Path('/app/sql/init_mysql.sql').read_text().split(';'):
            if statement.strip(): c.execute(statement)
        c.executemany('INSERT INTO usuarios(nombre,email) VALUES(%s,%s) ON DUPLICATE KEY UPDATE nombre=nombre',[(name,name+'@example.invalid') for name in ('ana','bea','carlos')])
        if SECURE:
            c.execute("CREATE USER IF NOT EXISTS 'app_lab'@'%%' IDENTIFIED BY %s",(secret('mysql_app'),))
            c.execute("ALTER USER 'app_lab'@'%%' IDENTIFIED BY %s",(secret('mysql_app'),))
            c.execute("REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'app_lab'@'%'")
            for table in ('usuarios', 'notas'):
                c.execute("GRANT SELECT,INSERT,UPDATE,DELETE ON tienda." + table + " TO 'app_lab'@'%'")
    con.close()

if __name__ == '__main__':
    print('Inicialización de escenarios y datos sintéticos:',MODE,flush=True)
    setup_pg(); setup_mysql()
    print('Inicialización completada; sin contraseñas mostradas.',flush=True)
