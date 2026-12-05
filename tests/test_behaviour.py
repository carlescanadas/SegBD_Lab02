"""Regresiones sin Docker: no se confunden con los ensayos de bases de datos."""
from contextlib import contextmanager
from pathlib import Path
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

def load(relative,name):
    spec = importlib.util.spec_from_file_location(name,ROOT/relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

safe = load('app/seguro.py','test_safe_app')
negative = load('app/negative_checks.py','test_negative_checks')

class Cursor:
    def __init__(self,rows=()):
        self.calls=[]
        self.rows=rows
        self.lastrowid=1
    def __enter__(self): return self
    def __exit__(self,*args): return False
    def execute(self,query,args=None):
        # PyMySQL usa el operador % al interpolar los parámetros escapados.
        if args is not None: query % tuple(repr(v) for v in args)
        self.calls.append((query,args))
    def executemany(self,query,values):
        for args in values: self.execute(query,args)
    def fetchall(self): return self.rows
    def fetchone(self): return self.rows[0] if self.rows else None
class Connection:
    def __init__(self,rows=()):
        self.c=Cursor(rows)
        self.commits=0
    def cursor(self): return self.c
    def commit(self): self.commits+=1
    def close(self): pass
    def rollback(self): pass

class Parameterization(unittest.TestCase):
    def test_select_keeps_payload_in_bound_value(self):
        conn=Connection()
        attack="no' OR '1'='1' -- "
        safe.select_users(conn,attack)
        sql,args=conn.c.calls[0]
        self.assertNotIn(attack,sql)
        self.assertEqual(args,(attack,))
    def test_insert_accepts_legitimate_quote_as_bound_text(self):
        conn=Connection()
        safe.insert_note(conn,"O'Brien",3)
        self.assertEqual(conn.c.calls[0][1],("O'Brien",3))
        self.assertEqual(conn.commits,1)
    def test_invalid_priorities_never_reach_database(self):
        for value in (0,6,True,None,'1 OR 1=1',"1), ('x',99) -- ",3.0,' 3'):
            with self.subTest(value=value):
                conn=Connection()
                with self.assertRaises(ValueError): safe.insert_note(conn,'x',value)
                self.assertEqual(conn.c.calls,[])
    def test_invalid_name_type_and_size_do_not_execute(self):
        for value in (None,42,'x'*81):
            conn=Connection()
            with self.assertRaises(ValueError): safe.select_users(conn,value)
            self.assertEqual(conn.c.calls,[])
    def test_invalid_message_does_not_execute(self):
        for value in (None,[], 'x'*161):
            conn=Connection()
            with self.assertRaises(ValueError): safe.insert_note(conn,value,1)
            self.assertEqual(conn.c.calls,[])

class RejectionClassification(unittest.TestCase):
    def test_pg_missing_password_is_denial(self):
        self.assertTrue(negative.pg_password_denial(Exception('fe_sendauth: no password supplied')))
    def test_pg_network_failure_is_not_denial(self):
        for text in ('connection refused','timeout expired','could not translate host name','certificate verify failed'):
            self.assertFalse(negative.pg_password_denial(Exception(text)))
    def test_mysql_auth_error_only(self):
        self.assertTrue(negative.mysql_password_denial(Exception(1045,'Access denied')))
        for code in (2002,2003,2013,2026):
            self.assertFalse(negative.mysql_password_denial(Exception(code,'connection failure')))
    def test_plaintext_requires_hba_rejection(self):
        self.assertTrue(negative.pg_plaintext_denial(Exception('pg_hba.conf rejects connection for host, no encryption')))
        self.assertFalse(negative.pg_plaintext_denial(Exception('connection refused')))
    def test_distinct_tls_failure_causes(self):
        self.assertTrue(negative.pg_ca_denial(Exception('SSL error: certificate verify failed')))
        self.assertTrue(negative.pg_hostname_denial(Exception('server certificate does not match host name')))
        self.assertFalse(negative.pg_ca_denial(Exception('root certificate file does not exist')))
        self.assertFalse(negative.pg_hostname_denial(Exception('DNS lookup failure')))

class BootstrapRegression(unittest.TestCase):
    def test_mysql_account_queries_format_literal_percent_correctly(self):
        connection=Connection()
        fake_common=types.SimpleNamespace(pg=lambda:None,mysql=lambda:connection,
            secret=lambda name:'synthetic_secret_for_test',SECURE=True,MODE='secure')
        fake_pg=types.SimpleNamespace(OperationalError=RuntimeError)
        fake_my=types.SimpleNamespace(err=types.SimpleNamespace(OperationalError=RuntimeError))
        with patch.dict(sys.modules,{'common':fake_common,'psycopg2':fake_pg,'pymysql':fake_my}):
            module=load('app/bootstrap.py','test_bootstrap_impl')
        with patch.object(module,'Path',lambda name:ROOT/'init_mysql.sql'):
            module.setup_mysql()
        account=[call for call in connection.c.calls if call[0].startswith(('CREATE USER','ALTER USER'))]
        self.assertEqual(len(account),2)
        for sql,args in account:
            self.assertIn("'app_lab'@'%'",sql % tuple(repr(x) for x in args))
        self.assertTrue(any(sql.startswith('REVOKE ALL PRIVILEGES') for sql,_ in connection.c.calls))

class PackagingRegression(unittest.TestCase):
    def test_docker_user_is_single_valid_specifier(self):
        instructions=[line.split(None,1)[1] for line in (ROOT/'app/Dockerfile').read_text().splitlines() if line.startswith('USER ')]
        self.assertEqual(instructions,['0:0'])
    def test_distribution_excludes_private_data_and_symlinks(self):
        module=load('scripts/project_files.py','test_project_files')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'app').mkdir()
            (root/'.secrets').mkdir()
            (root/'app/good.py').write_text('pass')
            (root/'app/token.key').write_text('private')
            (root/'.secrets/token').write_text('private')
            (root/'app/link.py').symlink_to(root/'.secrets/token')
            self.assertEqual([x.relative_to(root).as_posix() for x in module.source_files(root)],['app/good.py'])
    def test_redaction_removes_known_password_and_private_key(self):
        module=load('scripts/redact_logs.py','test_redaction')
        original='pwd=SYNTHETIC_ABC\n-----BEGIN PRIVATE KEY-----\nSYNTHETIC_PRIVATE\n-----END PRIVATE KEY-----\n'
        clean=module.redact(original,['SYNTHETIC_ABC'])
        self.assertNotIn('SYNTHETIC_',clean)
        self.assertIn('[REDACTED]',clean)

class RestoreRegression(unittest.TestCase):
    def load_restore(self):
        with patch.dict(sys.modules,{'common':types.SimpleNamespace(pg=None,mysql=None),
              'evidence':types.SimpleNamespace(RUN_ID='test',utc_now=lambda:'test',write_json=None,redact=str)}):
            return load('app/restore_verify.py','test_restore_impl')
    def test_binary_roundtrip_has_same_canonical_hash(self):
        module=self.load_restore()
        a=Connection([(1,'ana',b'\x00\xff')])
        b=Connection([(1,'ana',memoryview(b'\x00\xff'))])
        self.assertEqual(module.table_hash(a,'usuarios'),module.table_hash(b,'usuarios'))
    def test_hash_detects_changed_values_with_equal_row_count(self):
        module=self.load_restore()
        a=Connection([(1,'ana','x')])
        b=Connection([(1,'ana','y')])
        self.assertNotEqual(module.table_hash(a,'usuarios')[1],module.table_hash(b,'usuarios')[1])
    def test_table_identifier_is_allowlisted(self):
        module=self.load_restore()
        with self.assertRaises(ValueError): module.table_hash(Connection(),'usuarios; DROP TABLE notas')

class SetupRegression(unittest.TestCase):
    @unittest.skipUnless(shutil.which('openssl'),'openssl no disponible')
    def test_new_installation_pki_is_idempotent_and_missing_secret_stops(self):
        module=load('scripts/setup.py','test_setup_impl')
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            with patch.multiple(module,ROOT=root,SECRETS=root/'.secrets',RUNTIME=root/'.runtime',CERTS=root/'certs'):
                module.main()
                first={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
                module.main()
                second={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
                self.assertEqual(first,second)
                self.assertTrue((root/'certs/untrusted-ca.crt').exists())
                self.assertFalse((root/'.runtime/untrusted-ca.key').exists())
                (root/'.secrets/pg_admin').unlink()
                with self.assertRaisesRegex(RuntimeError,'Faltan secretos'): module.main()
                self.assertFalse((root/'.secrets/pg_admin').exists())


class FailureEvidenceRegression(unittest.TestCase):
    def test_failed_suite_keeps_logs_and_nonzero_exit(self):
        # Contrato del orquestador mediante un Docker falso, sin escribir PASS de BBDD.
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            shutil.copytree(ROOT/'scripts',root/'scripts')
            (root/'.runtime').mkdir()
            (root/'.runtime/instance-id').write_text('abcdef012345')
            (root/'bin').mkdir()
            fake=root/'bin/docker'
            fake.write_text("""#!/usr/bin/env python3
import json,sys
args=sys.argv[1:]
if args[0]=='version':print('test-client / test-server')
elif args[:2]==['compose','version']:print('2.5.0-test')
elif args[0]=='inspect':
    rows=[]
    for name,port,host in [('postgres','5432/tcp','15432'),('mysql','3306/tcp','13306')]:
        rows.append({'Config':{'Labels':{'com.docker.compose.service':name},'Image':'mock'},'Image':'mock-id','State':{'Running':True},'NetworkSettings':{'Ports':{port:[{'HostIp':'127.0.0.1','HostPort':host}]},'Networks':{'lab':{}}}})
    print(json.dumps(rows))
elif args[:2]==['network','inspect']:print('[{"Name":"lab","Internal":false}]')
elif 'run' in args:
    print('synthetic integration command failed')
    sys.exit(7)
elif 'ps' in args and '-q' in args:print('fake-pg fake-my')
elif 'logs' in args or 'exec' in args:print('synthetic service diagnostic')
else:print('synthetic compose status')
""")
            fake.chmod(0o755)
            env=dict(os.environ,PATH=str(root/'bin')+os.pathsep+os.environ.get('PATH',''))
            result=subprocess.run(['bash','scripts/test.sh','vulnerable'],cwd=root,env=env,text=True,capture_output=True)
            self.assertEqual(result.returncode,7,result.stdout+result.stderr)
            out=root/'evidence/vulnerable'
            self.assertIn('synthetic integration command failed',(out/'test-console.log').read_text())
            self.assertIn('synthetic service diagnostic',(out/'services.log').read_text())
            self.assertFalse((out/'summary.json').exists())
            self.assertEqual(json.loads((out/'failure.json').read_text())['status'],'FAIL')
            self.assertTrue((out/'files.sha256').is_file())


    def test_backup_cannot_reuse_old_pass_after_tools_start_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            shutil.copytree(ROOT/'scripts',root/'scripts')
            (root/'.runtime').mkdir()
            (root/'.runtime/instance-id').write_text('abcdef012345')
            out=root/'evidence/secure'
            out.mkdir(parents=True)
            (out/'metadata.json').write_text(json.dumps({'run_id':'synthetic_run','phase':'tested','exit_code':0}))
            (out/'recovery.json').write_text(json.dumps({'run_id':'synthetic_run','backup_id':'old','status':'PASS','checks':{'old':True}}))
            (root/'bin').mkdir()
            fake=root/'bin/docker'
            fake.write_text("""#!/usr/bin/env python3
import sys
args=sys.argv[1:]
if 'run' in args:
    print('synthetic tools startup failure')
    sys.exit(7)
print('synthetic output')
""")
            fake.chmod(0o755)
            env=dict(os.environ,PATH=str(root/'bin')+os.pathsep+os.environ.get('PATH',''))
            result=subprocess.run(['bash','scripts/backup_restore.sh'],cwd=root,env=env,text=True,capture_output=True)
            self.assertEqual(result.returncode,7,result.stdout+result.stderr)
            recovery=json.loads((out/'recovery.json').read_text())
            operation=json.loads((out/'recovery-operation.json').read_text())
            self.assertEqual(recovery['status'],'FAIL')
            self.assertNotEqual(recovery['backup_id'],'old')
            self.assertEqual(recovery['backup_id'],operation['backup_id'])
            self.assertEqual(operation['exit_code'],7)
            self.assertEqual(operation['last_stage'],'verification')
            self.assertEqual(recovery['checks'],{})

if __name__=='__main__':
    unittest.main()
