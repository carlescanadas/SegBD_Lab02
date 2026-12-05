import unittest
from pathlib import Path
R=Path(__file__).resolve().parents[1]
class StaticSafety(unittest.TestCase):
    def test_secure_no_published_database_ports(self):
        t=(R/'docker-compose.yml').read_text()
        self.assertNotIn('ports:',t)
        self.assertIn('internal: true',t)
    def test_vulnerable_loopback_only(self):
        t=(R/'compose.vulnerable.yml').read_text()
        self.assertIn('127.0.0.1:',t)
        self.assertNotIn('0.0.0.0:',t)
    def test_secrets_ignored(self):
        t=(R/'.gitignore').read_text()
        for x in ('.secrets/','certs/','evidence/','backups/'):self.assertIn(x,t)
    def test_query_is_parameterized(self):
        t=(R/'app'/'seguro.py').read_text()
        self.assertIn('WHERE nombre=%s',t)
        self.assertIn('VALUES (%s,%s)',t)
    def test_tls_expected(self):
        t=(R/'scripts'/'pg_tls_entrypoint.sh').read_text()
        self.assertIn('hostnossl all all all reject',t)
        self.assertIn('local all all peer',t)
        self.assertIn('ssl=on',t)
if __name__=='__main__':unittest.main()
