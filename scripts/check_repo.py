"""Comprobación de contenido distribuible; no analiza todo el historial Git."""
import subprocess
import sys
from pathlib import Path
from project_files import ROOT, source_files
PRIVATE = {'.secrets','certs','evidence','backups','.runtime','.env'}
if (ROOT/'.git').exists():
    result = subprocess.run(['git','ls-files','-z'],cwd=ROOT,capture_output=True,check=True)
    paths = [ROOT/x.decode() for x in result.stdout.split(b'\0') if x]
else:
    paths = list(source_files())
    print('Distribución sin Git: se revisan archivos distribuibles, no el historial.')
known = []
for path in (ROOT/'.secrets').glob('*'):
    if path.is_file() and not path.name.endswith('.key'):
        try: token = path.read_bytes().strip()
        except OSError: continue
        if len(token)>16: known.append(token)
bad = []
for path in paths:
    rel = path.relative_to(ROOT)
    if path.is_symlink() or any(p in PRIVATE for p in rel.parts):
        bad.append(str(rel)); continue
    if not path.is_file(): continue
    value = path.read_bytes()
    if any(token in value for token in known):
        bad.append(str(rel))
    # Detecta bloques PEM reales; no coincide con los patrones literales del redactor.
    if any(b'-----BEGIN '+kind+b' PRIVATE KEY-----\n' in value for kind in (b'RSA',b'EC',b'OPENSSH')) or b'-----BEGIN PRIVATE KEY-----\n' in value:
        bad.append(str(rel))
if bad:
    print('No distribuir: recursos privados detectados en '+', '.join(sorted(set(bad))),file=sys.stderr)
    sys.exit(1)
print('Revisión de rutas, claves PEM y secretos conocidos: correcta. No equivale a una auditoría del historial.')
