"""Clasifica denegaciones concretas; un timeout o fallo DNS nunca acredita una defensa."""
def pg_password_denial(exc):
    value = str(exc).lower()
    return getattr(exc, 'pgcode', None) == '28P01' or any(
        text in value for text in ('no password supplied', 'password authentication failed'))

def mysql_password_denial(exc):
    return bool(getattr(exc, 'args', ())) and exc.args[0] == 1045

def pg_plaintext_denial(exc):
    value = str(exc).lower()
    return 'pg_hba.conf rejects connection' in value and any(
        text in value for text in ('no encryption', 'ssl off'))

def pg_ca_denial(exc):
    return 'certificate verify failed' in str(exc).lower()

def pg_hostname_denial(exc):
    return 'does not match host name' in str(exc).lower()
