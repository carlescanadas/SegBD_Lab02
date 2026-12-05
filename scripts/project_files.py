"""Lista positiva común para distribución y huella de fuentes."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOP = {'.env.example','.gitignore','.dockerignore','Makefile','README.md',
       'docker-compose.yml','compose.vulnerable.yml','init_mysql.sql',
       'init_postgres.sql','init_postgres_vulnerable.sql'}
TREES = {'app','scripts','tests','docs'}
SUFFIXES = {'.py','.sh','.md','.sql','.txt','.json','.yml','.yaml'}

def source_files(root=ROOT):
    for path in sorted(root.rglob('*')):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if len(rel.parts)==1 and rel.name in TOP:
            yield path
        elif rel.parts[0] in TREES and '__pycache__' not in rel.parts:
            if path.name=='Dockerfile' or path.suffix in SUFFIXES:
                yield path
