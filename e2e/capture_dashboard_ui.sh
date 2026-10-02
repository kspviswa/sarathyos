#!/usr/bin/env bash
#
# Bring up the gateway dashboard server with a seeded SC fleet and capture the
# Clients view (job spec section H, steps 4-8).
#
# What is real here: the gateway's own aiohttp DashboardChannel, the real
# `/api/sc/*` routes, the real NodeRegistry, and the real React build served from
# `sarathy/channels/dashboard/static/`. The fleet is seeded through the registry
# API — the same code path `sarathy sc node add` uses — with last_seen values
# chosen to land each node in a specific health band. That is fixture *data*, not a
# fixture view: the badges are computed by the gateway from those timestamps, and
# the view is the shipped component.
#
# Usage: ./capture_dashboard_ui.sh [--keep]

set -Eeuo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/.." && pwd)"
SARATHY_DIR="${SARATHY_DIR:-$(cd -- "$HERE/../.." && pwd)/sarathy}"
DASH="$SARATHY_DIR/dashboard"
SRV_PID=""
KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sc-dash.XXXXXX")"
PORT="${SC_DASHBOARD_PORT:-18080}"
PAIRED_KEY="sara-dashboard-shot"

# Resolved before the EXIT trap is installed: cleanup references it, and under
# `set -u` an unset variable there would abort the teardown and leave the server
# listening.
if [[ -x "$SARATHY_DIR/.venv/bin/python" ]]; then
  PY_BIN="$SARATHY_DIR/.venv/bin/python"
else
  PY_BIN="$(command -v python3)"
fi
export SC_PROTOS_DIR="$ROOT/protos"

cleanup() {
  local status=$?
  set +e
  if [[ -n "$SRV_PID" ]]; then
    kill -TERM "$SRV_PID" 2>/dev/null
    for _ in $(seq 1 30); do
      kill -0 "$SRV_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "$SRV_PID" 2>/dev/null
  fi
  if [[ $KEEP -eq 0 && -d "$WORKDIR" ]]; then
    "$PY_BIN" -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$WORKDIR"
  else
    echo "[dash-ui] workspace kept at $WORKDIR"
  fi
  return $status
}
trap cleanup EXIT

echo "[dash-ui] building the dashboard"
(cd "$DASH" && npm run build >"$WORKDIR/build.log" 2>&1) || {
  echo "[dash-ui] build failed:"; tail -30 "$WORKDIR/build.log"; exit 1;
}
[[ -f "$SARATHY_DIR/sarathy/channels/dashboard/static/index.html" ]] \
  || { echo "[dash-ui] the build produced no index.html"; tail -20 "$WORKDIR/build.log"; exit 1; }
echo "[dash-ui] built into sarathy/channels/dashboard/static/"

echo "[dash-ui] starting the gateway dashboard server with a seeded fleet"
SC_DASHBOARD_PORT="$PORT" SC_DASHBOARD_PAIRING_KEY="$PAIRED_KEY" \
SC_SEED_DB="$WORKDIR/nodes.db" \
  "$PY_BIN" "$HERE/dashboard_server.py" >"$WORKDIR/server.log" 2>&1 &
SRV_PID=$!

for _ in $(seq 1 120); do
  curl -sS --max-time 2 "http://127.0.0.1:$PORT/api/auth/pair" -o /dev/null 2>/dev/null && break
  sleep 0.25
done
if ! curl -sS --max-time 3 "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1; then
  echo "[dash-ui] the server did not come up (401 is expected without a token):"
  tail -40 "$WORKDIR/server.log"
  exit 1
fi
PAIR_TOKEN="$(curl -sS --max-time 5 -X POST -H 'Content-Type: application/json' \
  -d "{\"key\":\"$PAIRED_KEY\",\"deviceName\":\"screenshot harness\"}" \
  "http://127.0.0.1:$PORT/api/auth/pair" | "$PY_BIN" -c 'import json,sys; print(json.load(sys.stdin).get("token",""))')"
if [[ -z "$PAIR_TOKEN" ]]; then
  echo "[dash-ui] could not pair with the dashboard"
  tail -40 "$WORKDIR/server.log"
  exit 1
fi
echo "[dash-ui] paired; the fleet is seeded"

echo "[dash-ui] capturing the Clients view"
(cd "$HERE/ui" && node capture_dashboard.mjs \
  --base "http://127.0.0.1:$PORT" \
  --token "$PAIR_TOKEN" \
  --out "$ROOT/e2e/screenshots/dashboard")

echo "[dash-ui] screenshots in $ROOT/e2e/screenshots/dashboard"
exit 0
