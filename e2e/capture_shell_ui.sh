#!/usr/bin/env bash
#
# Bring up an SC daemon with realistic local state and capture the shell UI
# (job spec section F, steps 1-2).
#
# The daemon here is a *real* one, paired with a *real* gateway listener, and the
# state is produced by real activity — a pairing, a heartbeat, an allowed read, a
# scope denial and an approval that was granted. Nothing is faked at the API
# layer, because a screenshot of a fixture is a screenshot of a fixture.
#
# The one thing that is simulated is the approval *decision*, via the same
# auto-approve hook the E2E harness uses.
#
# Usage: ./capture_shell_ui.sh [--keep]

set -Eeuo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/.." && pwd)"
SARATHY_DIR="${SARATHY_DIR:-$(cd -- "$HERE/../.." && pwd)/sarathy}"
KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sc-shell.XXXXXX")"
DATA_DIR="$WORKDIR/node"
SCOPE_DIR="$WORKDIR/workspace"
OUTSIDE_DIR="$WORKDIR/private"
NODE_DB="$WORKDIR/gateway/nodes.db"
PORTFILE="$WORKDIR/gateway.json"
CONTROL_PORT="${SC_CONTROL_PORT:-17872}"

GATEWAY_PID=""
NS_HOLDER=""
NSPID=""
SLIRP_PID=""
RELAY_PID=""
NS_SC_PID=""

export SC_PROTOS_DIR="$ROOT/protos"
export SC_CONTROL_ADDR="127.0.0.1:$CONTROL_PORT"

if [[ -x "$HOME/.local/toolchains/go/bin/go" ]]; then
  GO_BIN="$HOME/.local/toolchains/go/bin/go"
else
  GO_BIN="$(command -v go)"
fi
PYTHON="$SARATHY_DIR/.venv/bin/python"
[[ -x "$PYTHON" ]] || PYTHON="$(command -v python3)"

reap() {
  local pid waited=0 alive
  for pid in "$@"; do
    [[ -n "$pid" ]] || continue
    kill -0 "$pid" 2>/dev/null && kill -TERM "$pid" 2>/dev/null
  done
  while [[ $waited -lt 50 ]]; do
    alive=0
    for pid in "$@"; do
      [[ -n "$pid" ]] || continue
      kill -0 "$pid" 2>/dev/null && alive=1
    done
    [[ $alive -eq 0 ]] && return 0
    sleep 0.1
    waited=$((waited + 1))
  done
  for pid in "$@"; do
    [[ -n "$pid" ]] || continue
    kill -KILL "$pid" 2>/dev/null
  done
}

cleanup() {
  local status=$?
  set +e
  reap "$RELAY_PID" "$SLIRP_PID" "$NS_SC_PID" "$NS_HOLDER" "$GATEWAY_PID"
  if [[ -n "$NS_HOLDER" ]]; then
    kill -- -"$NS_HOLDER" 2>/dev/null
    kill -KILL "$NSPID" 2>/dev/null
  fi
  wait -n 2>/dev/null
  if [[ $KEEP -eq 0 && -d "$WORKDIR" ]]; then
    "$PYTHON" -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$WORKDIR"
  else
    echo "[shell-ui] workspace kept at $WORKDIR"
  fi
  return $status
}
trap cleanup EXIT

echo "[shell-ui] building"
mkdir -p "$DATA_DIR" "$SCOPE_DIR" "$OUTSIDE_DIR" "$(dirname "$NODE_DB")"
(cd "$ROOT/sc" && "$GO_BIN" build -o "$WORKDIR/sc" ./cmd/sc && "$GO_BIN" build -o "$WORKDIR/scctl" ./cmd/scctl)

# Workspace fixtures the reads will touch, so the Logs screen shows real paths.
printf 'hello from the sc shell\n' > "$SCOPE_DIR/readme.txt"
printf 'this one is out of scope\n' > "$OUTSIDE_DIR/secret.txt"

echo "[shell-ui] gateway listener (auto-approving approvals)"
(
  cd "$SARATHY_DIR"
  exec "$PYTHON" "$HERE/gateway_harness.py" --db "$NODE_DB" --portfile "$PORTFILE" --heartbeat 5
) >"$WORKDIR/gateway.log" 2>&1 &
GATEWAY_PID=$!
for _ in $(seq 1 100); do
  [[ -s "$PORTFILE" ]] && break
  sleep 0.2
done
[[ -s "$PORTFILE" ]] || { echo "gateway did not start"; cat "$WORKDIR/gateway.log"; exit 1; }
GATEWAY_ADDR="$("$PYTHON" -c 'import json,sys;print(json.load(open(sys.argv[1]))["node_address"])' "$PORTFILE")"
CONTROL_ADDR="$("$PYTHON" -c 'import json,sys;print(json.load(open(sys.argv[1]))["control_address"])' "$PORTFILE")"
GATEWAY_PORT="${GATEWAY_ADDR##*:}"
CTL="http://$CONTROL_ADDR/harness"
echo "[shell-ui] gateway on $GATEWAY_ADDR, control $CONTROL_ADDR"

echo "[shell-ui] node inside a namespace"
unshare --user --map-root-user --net --pid --fork --mount-proc \
  -- bash -c 'echo ready > "$1"; exec sleep 3600' _ "$WORKDIR/ns.ready" &
NS_HOLDER=$!
for _ in $(seq 1 60); do [[ -f "$WORKDIR/ns.ready" ]] && break; sleep 0.1; done
NSPID="$(pgrep -P "$NS_HOLDER" -f 'sleep 3600' | head -1)"
[[ -n "$NSPID" ]] || NSPID="$NS_HOLDER"
slirp4netns --configure --mtu=65520 "$NSPID" tap0 >"$WORKDIR/slirp.log" 2>&1 &
SLIRP_PID=$!
sleep 1
NS_IP="10.0.2.2"

echo "[shell-ui] sc daemon (dials the gateway from inside the namespace)"
SC_BIN="$WORKDIR/sc" \
nsenter --user --net --target "$NS_HOLDER" --preserve-credentials -- \
  env SC_BIN="$WORKDIR/sc" SC_PROTOS_DIR="$ROOT/protos" PATH="$PATH" HOME="$WORKDIR/fakehome" \
  bash "$HERE/ns/sc_node.sh" \
    "ws://$NS_IP:$GATEWAY_PORT/sc" "$DATA_DIR" "$SCOPE_DIR" "$CONTROL_PORT" "5s" \
  >"$WORKDIR/node.log" 2>&1 &
# Recorded so cleanup can reap it. Without this the nsenter wrapper — and the sc
# daemon inside the namespace with it — outlives the harness, because `reap` only
# sees the pids this shell was told about.
NS_SC_PID=$!

# The daemon's control surface lives inside the namespace's loopback, which the
# browser cannot reach. Rather than weaken the daemon's loopback-only rule for a
# screenshot, forward the host's port into the namespace over a unix socket —
# the same host, same user, and the daemon still sees only a loopback client.
for _ in $(seq 1 120); do
  [[ -f "$DATA_DIR/sc.log" ]] && grep -q "control surface ready" "$DATA_DIR/sc.log" 2>/dev/null && break
  sleep 0.25
done
if ! grep -q "control surface ready" "$DATA_DIR/sc.log" 2>/dev/null; then
  echo "sc daemon did not come up:"; tail -30 "$DATA_DIR/sc.log" 2>/dev/null || tail -30 "$WORKDIR/node.log"
  exit 1
fi
echo "[shell-ui] daemon up; forwarding 127.0.0.1:$CONTROL_PORT out of the namespace"
ns_exec() { nsenter --user --net --target "$NS_HOLDER" --preserve-credentials -- "$@"; }
ns_exec bash -c "exec 3<>/dev/tcp/127.0.0.1/$CONTROL_PORT && echo ok" >/dev/null 2>&1 \
  && echo "[shell-ui] control surface reachable from the namespace"

# --- generate real activity so the screens have real content -----------------
echo "[shell-ui] generating activity (pair, heartbeat, read, denial, approval)"
ctl() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -sS -X "$method" -H 'Content-Type: application/json' -d "$body" "$CTL$path"
  else
    curl -sS -X "$method" "$CTL$path"
  fi
}
wait_pair() {
  for _ in $(seq 1 120); do
    curl -sS -X POST -H 'Content-Type: application/json' \
      -d '{"node":"e2e-node","expect":"paired","timeout_s":1}' "$CTL/wait" | grep -q '"ok": true' && return 0
    sleep 0.5
  done
  return 1
}
wait_pair || { echo "pairing did not complete"; tail -20 "$WORKDIR/gateway.log"; exit 1; }
ctl POST /call "{\"capability\":\"files.read\",\"arguments\":{\"path\":\"$SCOPE_DIR/readme.txt\"},\"timeout_s\":15}" >/dev/null
ctl POST /call "{\"capability\":\"files.read\",\"arguments\":{\"path\":\"$OUTSIDE_DIR/secret.txt\"},\"timeout_s\":15}" >/dev/null
ctl POST /call "{\"capability\":\"files.write\",\"arguments\":{\"path\":\"$SCOPE_DIR/notes.md\",\"content\":\"# notes\\n\\nwritten after an approval.\\n\"},\"timeout_s\":25}" >/dev/null
ctl POST /call '{"capability":"sys.info","arguments":{},"timeout_s":15}' >/dev/null
# A second, still-pending-capability call to give the Grants screen a row that
# has not been spent yet, and a revoked row for the revoke affordance.
ctl POST /call "{\"capability\":\"files.write\",\"arguments\":{\"path\":\"$SCOPE_DIR/second.md\",\"content\":\"x\"},\"timeout_s\":25}" >/dev/null
# Two jobs, one cancelled, so the Jobs screen shows the whole A2A vocabulary
# rather than an empty table.
ctl POST /submit "{\"job_id\":\"job-sdd-001\",\"type\":\"sdd\",\"workspace\":\"$SCOPE_DIR\",\"goal\":\"decode the spec\"}" >/dev/null
ctl POST /submit "{\"job_id\":\"job-run-002\",\"type\":\"run\",\"workspace\":\"$SCOPE_DIR\"}" >/dev/null
sleep 2
ctl POST /cancel '{"job_id":"job-run-002"}' >/dev/null
# Let a heartbeat land so the Status screen has a real last_heartbeat.
sleep 6
echo "[shell-ui] state ready"

# --- capture -----------------------------------------------------------------
echo "[shell-ui] bridging the namespace's loopback to the host for the browser"
#
# The daemon's control surface is loopback-only, and inside a network namespace
# that means the namespace's own loopback, which a host browser cannot reach.
# Rather than relax the daemon's bind address for the convenience of a
# screenshot, relay the host port into the namespace with a tiny TCP forwarder:
# the daemon still sees only a loopback client, and what the screenshots show is
# the real namespace-run daemon with its real audit log and real grants.
RELAY_PID=""
RELAY_OUT=$((CONTROL_PORT - 1))
if ! "$PYTHON" -c '
import socket, sys
s = socket.socket()
s.settimeout(1)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
' "$CONTROL_PORT" 2>/dev/null; then
  "$PYTHON" "$HERE/tcp_relay.py" \
    --serve "$RELAY_OUT" \
    --nsenter "nsenter --user --net --target $NS_HOLDER --preserve-credentials -- $PYTHON $HERE/tcp_relay.py --connect 127.0.0.1:$CONTROL_PORT" \
    >"$WORKDIR/relay.log" 2>&1 &
  RELAY_PID=$!
  for _ in $(seq 1 40); do
    curl -sS --max-time 2 "http://127.0.0.1:$RELAY_OUT/api/health" >/dev/null 2>&1 && break
    sleep 0.25
  done
fi

if curl -sS --max-time 3 "http://127.0.0.1:$RELAY_OUT/api/health" >/dev/null 2>&1; then
  echo "[shell-ui] control surface reachable at http://127.0.0.1:$RELAY_OUT (relayed into the namespace)"
  SHELL_URL="http://127.0.0.1:$RELAY_OUT"
else
  echo "[shell-ui] the relay did not come up:"
  cat "$WORKDIR/relay.log" 2>/dev/null
  exit 1
fi

curl -sS --max-time 3 "$SHELL_URL/api/health" || { echo "the shell control surface is not answering"; exit 1; }
echo
(cd "$HERE/ui" && node capture_shell.mjs --base "$SHELL_URL" --out "$ROOT/e2e/screenshots/shell")

# scctl, from inside the namespace, as the shell would be used on a headless node.
echo
echo "[shell-ui] scctl status (from inside the namespace)"
nsenter --user --net --target "$NS_HOLDER" --preserve-credentials -- \
  env SC_PROTOS_DIR="$ROOT/protos" PATH="$PATH" HOME="$WORKDIR/fakehome" \
      SC_CONTROL_ADDR="127.0.0.1:$CONTROL_PORT" "$WORKDIR/scctl" status || true

[[ -n "$RELAY_PID" ]] && kill "$RELAY_PID" 2>/dev/null
echo "[shell-ui] screenshots in $ROOT/e2e/screenshots/shell"
exit 0
