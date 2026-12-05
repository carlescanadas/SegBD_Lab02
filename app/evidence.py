"""Identidad y redacción de la ejecución: no crea resultados de integración."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import re

MODE = os.environ.get("MODE", "vulnerable")
RUN_ID = os.environ.get("LAB_RUN_ID", "manual")
if MODE not in {"vulnerable", "secure"} or not re.fullmatch(r"[A-Za-z0-9_-]+", RUN_ID):
    raise ValueError("Identidad de ejecución inválida")
MARKER = "lab02_" + RUN_ID + "_" + MODE
OUT = Path("/evidence") / MODE

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def redact(value):
    text = str(value)
    for path in Path("/run/secrets").glob("*"):
        if path.is_file() and not path.name.endswith(".key"):
            try:
                token = path.read_text().strip()
            except UnicodeError:
                continue
            if len(token) > 6:
                text = text.replace(token, "[REDACTED]")
    return text[:2000]

def write_json(name, data):
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / name
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    temporary.replace(path)
