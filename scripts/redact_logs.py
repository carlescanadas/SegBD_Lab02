"""Redacción de secretos conocidos, tanto en directo como sobre un archivo."""
from pathlib import Path
import sys
import re
ROOT = Path(__file__).resolve().parents[1]

def tokens():
    found = []
    for path in (ROOT/'.secrets').glob('*'):
        if path.is_file() and not path.name.endswith('.key'):
            try:
                value = path.read_text().strip()
            except UnicodeError:
                continue
            if len(value)>6:
                found.append(value)
    return sorted(found,key=len,reverse=True)

def redact(text, secrets):
    for value in secrets:
        text = text.replace(value,'[REDACTED]')
    return re.sub(r'-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----',
                  '[PRIVATE KEY REDACTED]',text,flags=re.S)

def main():
    secrets = tokens()
    if len(sys.argv)==3 and sys.argv[1]=='--stream':
        destination = Path(sys.argv[2])
        destination.parent.mkdir(parents=True,exist_ok=True)
        with destination.open('w') as stream:
            in_key = False
            for line in sys.stdin:
                if '-----BEGIN ' in line and 'PRIVATE KEY-----' in line:
                    in_key = True
                    line = '[PRIVATE KEY REDACTED]\n'
                elif in_key:
                    if '-----END ' in line and 'PRIVATE KEY-----' in line:
                        in_key = False
                    continue
                clean = redact(line,secrets)
                stream.write(clean)
                stream.flush()
                print(clean,end='',flush=True)
    elif len(sys.argv)==3:
        Path(sys.argv[2]).write_text(redact(Path(sys.argv[1]).read_text(errors='replace'),secrets))
    else:
        raise SystemExit('Uso: redact_logs.py origen destino | --stream destino')
if __name__=='__main__':
    main()
