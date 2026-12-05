#!/usr/bin/env bash
LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB_ROOT"
check_instance() { [[ -f .runtime/instance-id ]] || { echo 'Primero ejecuta make setup' >&2; return 2; }; }
set_mode() {
  case "${1:-}" in
    vulnerable) MODE=vulnerable; COMPOSE=compose.vulnerable.yml ;;
    secure) MODE=secure; COMPOSE=docker-compose.yml ;;
    *) echo 'Escenario: vulnerable|secure' >&2; return 2 ;;
  esac
}
dc() {
  check_instance || return $?
  local instance
  instance="$(cat .runtime/instance-id)"
  [[ "$instance" =~ ^[0-9a-f]{12}$ ]] || { echo 'ID de instalación inválido' >&2; return 2; }
  docker compose --project-name "sqlab-${instance}-${MODE}" -f "$COMPOSE" "$@"
}
