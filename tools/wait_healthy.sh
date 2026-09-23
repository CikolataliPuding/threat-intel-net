#!/usr/bin/env bash
# Usage: tools/wait_healthy.sh <service> [timeout_seconds]
# PROJECT_SPEC Section 18.3: do not move on to the next engine instance until this one is healthy.
# The service must define a healthcheck in docker-compose.yml (engine /health = ready).
set -euo pipefail
SERVICE="${1:?service name required}"
TIMEOUT="${2:-120}"
CID="$(docker compose ps -q "$SERVICE")"
if [ -z "$CID" ]; then echo "ERROR: $SERVICE is not running" >&2; exit 1; fi
for ((i = 0; i < TIMEOUT; i++)); do
  STATUS="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}' "$CID")"
  case "$STATUS" in
    healthy) echo "$SERVICE is ready"; exit 0 ;;
    no-healthcheck) echo "ERROR: no healthcheck defined for $SERVICE" >&2; exit 1 ;;
  esac
  sleep 1
done
echo "ERROR: $SERVICE not healthy within ${TIMEOUT} s; rollout aborted" >&2
exit 1
