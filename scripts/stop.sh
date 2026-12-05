#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
set_mode "${1:-}"
if [[ ! -f .runtime/instance-id ]];then exit 0;fi
instance="$(cat .runtime/instance-id)"
ids="$(docker ps -a -q --filter "label=com.docker.compose.project=sqlab-${instance}-${MODE}")" || exit $?
if [[ -z "$ids" ]];then echo "Sin contenedores de $MODE; se omite parada.";exit 0;fi
dc down --remove-orphans # nunca -v
