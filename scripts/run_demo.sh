#!/usr/bin/env bash
# One-command demo launcher: builds + starts the full stack, waits for
# every container to report healthy, tails logs so FL rounds and
# climbing accuracy are visible live, then prints the dashboard URLs.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f .env ]; then
  set -a; source .env; set +a
fi
GRAFANA_PORT="${GRAFANA_PORT:-3000}"
PROMETHEUS_PORT="${PROMETHEUS_PORT:-9090}"

echo "=== fl-ids-project: building images and starting the stack ==="
docker compose up --build -d

HEALTHCHECKED_SERVICES="fl_server fl_client_0 fl_client_1 fl_client_2 ebpf_agent_0 ebpf_agent_1 ebpf_agent_2 prometheus grafana"

echo
echo "=== waiting for containers to report healthy (up to 5 minutes) ==="
deadline=$(( $(date +%s) + 300 ))
while true; do
  all_healthy=true
  status_line=""
  for svc in $HEALTHCHECKED_SERVICES; do
    cid=$(docker compose ps -q "$svc" 2>/dev/null || true)
    if [ -z "$cid" ]; then
      status="starting"
    else
      status=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}' "$cid" 2>/dev/null || echo "unknown")
    fi
    status_line="${status_line}${svc}=${status} "
    if [ "$status" != "healthy" ] && [ "$status" != "no-healthcheck" ]; then
      all_healthy=false
    fi
  done
  echo "$status_line"
  if [ "$all_healthy" = true ]; then
    echo "=== all services healthy ==="
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "=== timed out waiting for healthy status -- check 'docker compose ps' and 'docker compose logs' ==="
    break
  fi
  sleep 5
done

echo
echo "=== Dashboards ==="
echo "  Grafana:    http://localhost:${GRAFANA_PORT}  (anonymous access enabled, admin/admin if login is shown)"
echo "  Prometheus: http://localhost:${PROMETHEUS_PORT}"
echo
echo "=== Try it ==="
echo "  python scripts/generate_attack_traffic.py    # inject synthetic attacks, watch detections light up"
echo "  python scripts/verify_privacy.py             # print the raw-vs-wire bytes PASS/FAIL table"
echo
echo "=== Tailing fl_server + fl_client logs (Ctrl+C to stop tailing; the stack keeps running) ==="
docker compose logs -f --tail=80 fl_server fl_client_0 fl_client_1 fl_client_2
