#!/usr/bin/env bash
set -euo pipefail
command -v docker >/dev/null || { echo 'Falta Docker Desktop.' >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo 'Abre Docker Desktop y espera al motor.' >&2; exit 2; }
docker compose version
command -v python3 >/dev/null || { echo 'Falta Python 3.' >&2; exit 2; }
python3 --version
command -v openssl >/dev/null || { echo 'Falta openssl.' >&2; exit 2; }
openssl version
printf 'Arquitectura del anfitrión: '; uname -m
echo 'Las imágenes PostgreSQL, MySQL y Python se descargan mediante Docker.'
