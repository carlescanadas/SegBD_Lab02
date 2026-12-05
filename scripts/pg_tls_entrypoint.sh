#!/usr/bin/env bash
set -euo pipefail
# Copia privada de la clave TLS legible por postgres sin ampliar permisos del host.
install -d -m 0700 -o postgres -g postgres /tmp/lab-ssl
cp /certs-source/server.key /tmp/lab-ssl/server.key
cp /certs-source/server.crt /tmp/lab-ssl/server.crt
cp /certs-source/ca.crt /tmp/lab-ssl/ca.crt
cat > /tmp/lab-ssl/pg_hba.conf <<'HBA'
local all all peer
hostnossl all all all reject
hostssl all all all scram-sha-256
HBA
chown postgres:postgres /tmp/lab-ssl/*
chmod 0600 /tmp/lab-ssl/server.key
exec /usr/local/bin/docker-entrypoint.sh postgres \
  -c hba_file=/tmp/lab-ssl/pg_hba.conf \
  -c ssl=on \
  -c ssl_cert_file=/tmp/lab-ssl/server.crt \
  -c ssl_key_file=/tmp/lab-ssl/server.key \
  -c ssl_ca_file=/tmp/lab-ssl/ca.crt \
  -c password_encryption=scram-sha-256 \
  -c "log_line_prefix=%m [%p] user=%u db=%d app=%a " \
  -c log_connections=on \
  -c log_disconnections=on \
  -c log_min_duration_statement=1000
