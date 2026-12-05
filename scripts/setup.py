"""Credenciales y PKI por instalación. No reescribe ni expone secretos existentes."""
from pathlib import Path
import secrets
import subprocess
import os

ROOT = Path(__file__).resolve().parents[1]
SECRETS = ROOT/'.secrets'
RUNTIME = ROOT/'.runtime'
CERTS = ROOT/'certs'


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    required = ('pg_admin', 'mysql_admin', 'pg_app', 'mysql_app', 'field_key')
    if (RUNTIME/'instance-id').exists():
        missing = [name for name in required if not (SECRETS/name).is_file()]
        if missing:
            raise RuntimeError('Faltan secretos de una instalación existente: restaura su copia privada; no se regeneran contraseñas frente a volúmenes existentes.')
    for directory in (SECRETS, RUNTIME, CERTS, CERTS/'postgres'):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
    identifier = RUNTIME/'instance-id'
    if not identifier.exists():
        identifier.write_text(secrets.token_hex(6))
        identifier.chmod(0o600)
    for name in ('pg_admin', 'mysql_admin', 'pg_app', 'mysql_app', 'field_key'):
        f=SECRETS/name
        if not f.exists():
            f.write_text(secrets.token_urlsafe(32))
            f.chmod(0o600)
    ca = CERTS/'ca.crt'
    ca_key = SECRETS/'ca.key'
    leaf_key = CERTS/'postgres'/'server.key'
    leaf_crt = CERTS/'postgres'/'server.crt'
    existing = [x.exists() for x in (ca,ca_key,leaf_key,leaf_crt)]
    if any(existing) and not all(existing):
        raise RuntimeError('PKI incompleta: conserva/restaura la instalación, no regeneres una parte aislada')
    if not all(existing):
        ca_cfg=RUNTIME/'ca.cnf'
        ca_cfg.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3_ca\n'
                          '[dn]\nCN=CA local SegBD Lab02\n[v3_ca]\n'
                          'basicConstraints=critical,CA:TRUE\n'
                          'keyUsage=critical,keyCertSign,cRLSign\n')
        run('openssl','req','-x509','-newkey','rsa:3072','-nodes',
            '-keyout',str(ca_key),'-out',str(ca),'-days','365',
            '-config',str(ca_cfg))
        ca_cfg.unlink(missing_ok=True)
        req=RUNTIME/'server.csr'
        run('openssl','req','-newkey','rsa:3072','-nodes','-keyout',str(leaf_key),
            '-out',str(req),'-subj','/CN=postgres')
        ext=RUNTIME/'server.ext'
        ext.write_text('subjectAltName=DNS:postgres,DNS:localhost\nextendedKeyUsage=serverAuth\n'
                       'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n')
        run('openssl','x509','-req','-in',str(req),'-CA',str(ca),'-CAkey',str(ca_key),
            '-CAcreateserial','-out',str(leaf_crt),'-days','90','-sha256','-extfile',str(ext))
        req.unlink(missing_ok=True)
        ext.unlink(missing_ok=True)
        (CERTS/'ca.srl').unlink(missing_ok=True)
    # Certificado de una CA ajena para una prueba negativa de validación TLS.
    # Su clave efímera se elimina y nunca se instala en el servidor.
    foreign = CERTS/'untrusted-ca.crt'
    if not foreign.exists():
        foreign_key = RUNTIME/'untrusted-ca.key'
        try:
            run('openssl','req','-x509','-newkey','rsa:2048','-nodes',
                '-keyout',str(foreign_key),'-out',str(foreign),'-days','365',
                '-subj','/CN=CA ajena ensayo negativo Lab02')
        finally:
            foreign_key.unlink(missing_ok=True)
    for certificate in (ca,leaf_crt,foreign):
        try:
            run('openssl','x509','-in',str(certificate),'-noout','-checkend','0')
        except subprocess.CalledProcessError as exc:
            raise RuntimeError('Certificado caducado o inválido: conserva secretos y volúmenes y renueva la PKI de forma controlada.') from exc
    run('openssl','verify','-CAfile',str(ca),'-verify_hostname','postgres',str(leaf_crt))
    for name in required:
        (SECRETS/name).chmod(0o600)
    # La CA pública se monta junto al certificado PG (una única ruta bind, compatible con Compose 2.5).
    pgca=CERTS/'postgres'/'ca.crt'
    pgca.write_bytes(ca.read_bytes())
    pgca.chmod(0o644)
    ca_key.chmod(0o600)
    leaf_key.chmod(0o600)
    print('Instalación local preparada. Secretos y claves privadas NO versionados.')

if __name__ == '__main__':
    main()
