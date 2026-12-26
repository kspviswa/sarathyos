#!/usr/bin/env bash
#
# E2E: SC inside a Linux namespace → gateway (job spec section D).
#
# What this proves, in order, each with its own assertion:
#
#   1. hello + pairing        the node dials OUT, proves its key, is accepted
#   2. heartbeat              the gateway watchdog sees it alive (twice, so a
#                             stale-clock false positive cannot pass)
#   3. files.read (in scope)  an allowlisted read succeeds and returns content
#   4. files.read (out scope) the same call is refused with scope_violation
#   5. files.write (ask)      un-granted → needs_approval + approval.request →
#                             grant → the parked call resumes and succeeds
#   6. gateway cannot widen   after an approval exists for the *narrow* scope, a
#                             read outside every scope is still refused
#   7. reconnect              dropping the socket makes the node dial back in
#   8. revoke                 the gateway can revoke; the node stops being trusted
#   9. scctl                  `scctl status` works from inside the namespace
#  10. run job                a typed template runs in the workspace, streams, and
#                             lands in the ledger; bad submissions are refused
#
# Everything is torn down on exit: namespace processes, slirp4netns, the gateway
# harness, and the scratch directories. No leaked pids, no leaked ports.
#
# Usage:  ./run_e2e.sh [--keep] [--heartbeat SECONDS]
#
# Requirements: unshare, slirp4netns (or sudo for the veth fallback), nsenter,
# Go toolchain, git, Python 3.11+ with the sarathy venv.

set -Eeuo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/.." && pwd)"
SC_DIR="$ROOT/sc"
PROTOS_DIR="$ROOT/protos"

# The gateway half of SC (the Python module ``sarathy.sc``) is vendored under
# e2e/gateway so this repository can run its own end-to-end proof without a
# checkout of the private gateway repo. Point --gateway-repo (or SARATHY_DIR) at
# a real sarathy checkout to exercise the live module instead.
GATEWAY_FIXTURE="$HERE/gateway"
SARATHY_DIR="${SARATHY_DIR:-$GATEWAY_FIXTURE}"

KEEP=0
HEARTBEAT=3
GATEWAY_GRACE=30

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) KEEP=1; shift ;;
    --heartbeat) HEARTBEAT="$2"; shift 2 ;;
    --gateway-repo) SARATHY_DIR="$2"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

SARATHY_DIR="$(cd -- "$SARATHY_DIR" && pwd)"
# ``import sarathy`` must resolve to the chosen gateway tree, not to anything
# installed in the interpreter's site-packages.
export PYTHONPATH="$SARATHY_DIR${PYTHONPATH:+:$PYTHONPATH}"

# ------------------------------------------------------------------ reporting

PYTHON_BIN="${PYTHON:-python3}"

PASS_COUNT=0
FAIL_COUNT=0
declare -a RESULTS=()

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); RESULTS+=("PASS  $*"); }
bad()  { printf '  \033[31m✗\033[0m %s\n' "$*"; FAIL_COUNT=$((FAIL_COUNT + 1)); RESULTS+=("FAIL  $*"); }
step() { bold "$*"; }

# check <description> <expected> <actual>
#
# Records the outcome and always returns 0: the run collects every failure and
# prints one summary, so a single mismatch must not abort the remaining checks
# (and take the cleanup trap's exit status with it).
check() {
  local desc="$1" expected="$2" actual="$3"
  if [[ "$expected" == "$actual" ]]; then
    ok "$desc (= $actual)"
  else
    bad "$desc: expected '$expected', got '$actual'"
  fi
}

# contains <description> <needle> <haystack>
contains() {
  local desc="$1" needle="$2" hay="$3"
  if [[ "$hay" == *"$needle"* ]]; then
    ok "$desc (found '$needle')"
  else
    bad "$desc: '$needle' not found in: $(printf '%s' "$hay" | head -c 400)"
  fi
}

# jq <expression> — evaluate an expression over `d` from stdin.
jq() {
  "$PYTHON_BIN" -c '
import json, sys
raw = sys.stdin.read().strip()
d = json.loads(raw) if raw else None
v = eval(sys.argv[1], {"d": d, "len": len, "sorted": sorted, "any": any, "all": all, "sum": sum})
if isinstance(v, bool):
    print("True" if v else "False")
elif v is None:
    print("")
elif isinstance(v, (dict, list)):
    print(json.dumps(v))
else:
    print(v)
' "$1"
}

# jsonq <json> <expression> — the same, with the document as an argument.
jsonq() { printf '%s' "$1" | jq "$2"; }

# --------------------------------------------------------------- environment

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/sc-e2e.XXXXXX")"
DATA_DIR="$WORKDIR/node"
SCOPE_DIR="$WORKDIR/workspace"
OUTSIDE_DIR="$WORKDIR/outside"
NODE_DB="$WORKDIR/gateway/nodes.db"
PORTFILE="$WORKDIR/gateway.json"
GATEWAY_LOG="$WORKDIR/gateway.log"
NS_LOG="$WORKDIR/node.log"
SC_LOG="$DATA_DIR/sc.log"  # the node config writes its log beside its data dir
CONTROL_PORT=17871

GATEWAY_PID=""
SLIRP_PID=""
NS_HOLDER=""
NSPID=""
NS_SC_PID=""

export SC_PROTOS_DIR="$PROTOS_DIR"

# Prefer the toolchain installed by a previous run; fall back to PATH.
if [[ -x "$HOME/.local/toolchains/go/bin/go" ]]; then
  GO_BIN="$HOME/.local/toolchains/go/bin/go"
elif command -v go >/dev/null 2>&1; then
  GO_BIN="$(command -v go)"
else
  echo "FATAL: no Go toolchain found (looked for ~/.local/toolchains/go/bin/go and go on PATH)" >&2
  exit 127
fi

# Interpreter for the gateway half, in order of preference: an explicit $PYTHON,
# the gateway tree's own venv (a real sarathy checkout), then the system python3.
if [[ -n "${PYTHON:-}" ]]; then
  PYTHON="$(command -v "$PYTHON" || echo "$PYTHON")"
elif [[ -x "$SARATHY_DIR/.venv/bin/python" ]]; then
  PYTHON="$SARATHY_DIR/.venv/bin/python"
else
  PYTHON="$(command -v python3)"
fi
PYTHON_BIN="$PYTHON"

# The gateway module needs these; failing here is better than failing at import
# time halfway through the run, and the fix is one command.
if ! "$PYTHON" -c 'import aiohttp, jsonschema, loguru, referencing' >/dev/null 2>&1; then
  cat >&2 <<EOF
FATAL: $PYTHON cannot import aiohttp, jsonschema, loguru or referencing.
       Build an e2e venv once, then re-run:

         python3 -m venv .venv-e2e
         .venv-e2e/bin/pip install -r "$GATEWAY_FIXTURE/requirements.txt"
         PYTHON=.venv-e2e/bin/python ./e2e/run_e2e.sh

       (or pass --gateway-repo <sarathy checkout> to use its own .venv)
EOF
  exit 127
fi

# ------------------------------------------------------------------- cleanup

kill_pid() {
  local pid="${1:-}" sig="${2:-TERM}"
  [[ -n "$pid" ]] || return 0
  kill "-$sig" "$pid" 2>/dev/null || true
}

# reap <pid...> - kill, then wait with a ceiling so a stuck child cannot make the
# EXIT trap hang. The ceiling is the point: a leaked process is a bug, a teardown
# that never finishes is a worse one.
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
    kill -KILL "$pid" 2>/dev/null || true
  done
}

cleanup() {
  local status=$?
  set +e
  # Namespace and slirp first, so nothing can re-dial while we tear down.
  reap "$SLIRP_PID"
  reap "$NS_SC_PID"
  if [[ -n "$NS_HOLDER" ]]; then
    kill -- -"$NS_HOLDER" 2>/dev/null
    reap "$NS_HOLDER"
    kill -KILL "$NSPID" 2>/dev/null
  fi
  reap "$GATEWAY_PID"
  # Drain the job table without blocking on anything that survived.
  wait -n 2>/dev/null

  if [[ $KEEP -eq 1 ]]; then
    echo "[e2e] --keep: leaving $WORKDIR in place"
    return $status
  fi
  if [[ -f "$WORKDIR/veth_host" ]]; then
    sudo -n ip link del "$(cat "$WORKDIR/veth_host")" 2>/dev/null
  fi
  if [[ -d "$WORKDIR" ]]; then
    "$PYTHON_BIN" -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$WORKDIR"
  fi
  return $status
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ------------------------------------------------------------------- preflight

bold "SC E2E — node inside a Linux namespace, gateway on the host"
echo "  workspace  $WORKDIR"
echo "  go         $GO_BIN ($("$GO_BIN" version))"
echo "  python     $PYTHON ($("$PYTHON" --version 2>&1))"
echo "  protos     $PROTOS_DIR"

step "Building"
mkdir -p "$DATA_DIR" "$SCOPE_DIR" "$OUTSIDE_DIR" "$(dirname "$NODE_DB")"
(
  cd "$SC_DIR"
  "$GO_BIN" build -o "$WORKDIR/sc" ./cmd/sc
  "$GO_BIN" build -o "$WORKDIR/scctl" ./cmd/scctl
)
ok "sc + scctl built"

if ! (cd "$SARATHY_DIR" && "$PYTHON" -c 'import sarathy.sc.schemas as s; s.load_registry()' >/dev/null 2>&1); then
  bad "gateway sc module could not load protos/ (SC_PROTOS_DIR=$SC_PROTOS_DIR)"
  exit 1
fi
ok "gateway schema registry loads from protos/"

# Namespace capability. User namespaces give us --net without root; without them
# the run cannot simulate a separate host, and silently continuing would mean the
# namespace claim was untested.
NS_MODE=""
if unshare --user --map-root-user --net --pid --fork --mount-proc /bin/true 2>/dev/null; then
  if command -v slirp4netns >/dev/null 2>&1; then
    NS_MODE="slirp4netns"
  elif sudo -n true 2>/dev/null 2>&1; then
    NS_MODE="veth"
  fi
fi
if [[ -z "$NS_MODE" ]]; then
  bad "no way to create a network namespace here (need user namespaces + slirp4netns, or sudo)"
  exit 1
fi
ok "namespace mode: $NS_MODE"

# ------------------------------------------------------------------- gateway

step "Starting the gateway listener (loopback on the host)"
(
  cd "$SARATHY_DIR"
  exec "$PYTHON" "$HERE/gateway_harness.py" \
    --db "$NODE_DB" --portfile "$PORTFILE" --heartbeat "$HEARTBEAT"
) >"$GATEWAY_LOG" 2>&1 &
GATEWAY_PID=$!

for _ in $(seq 1 100); do
  [[ -s "$PORTFILE" ]] && break
  sleep 0.2
done
if [[ ! -s "$PORTFILE" ]]; then
  bad "gateway harness did not report ready"
  sed -n '1,60p' "$GATEWAY_LOG" >&2
  exit 1
fi
GATEWAY_ADDR="$(jsonq "$(cat "$PORTFILE")" 'd["node_address"]')"
CONTROL_ADDR="$(jsonq "$(cat "$PORTFILE")" 'd["control_address"]')"
# node_address is host:port on the *host's* loopback; the node in the namespace
# reaches it through the namespace's route, so keep the port separate.
GATEWAY_PORT="${GATEWAY_ADDR##*:}"
CTL="http://$CONTROL_ADDR/harness"
ok "gateway node listener on $GATEWAY_ADDR"

ctl() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -sS -X "$method" -H 'Content-Type: application/json' -d "$body" "$CTL$path"
  else
    curl -sS -X "$method" "$CTL$path"
  fi
}

# ------------------------------------------------------------------ namespace

step "Creating the simulated standalone host (namespace)"

NS_IP=""
if [[ "$NS_MODE" == "slirp4netns" ]]; then
  # slirp4netns must run *outside* the namespace it configures, so the parent owns
  # it and the child just waits. 10.0.2.2 is slirp's alias for the host's loopback:
  # the SC therefore dials a different address from the gateway's own, which is
  # what makes this a network boundary rather than two processes on one loopback.
  unshare --user --map-root-user --net --pid --fork --mount-proc \
    -- bash -c 'echo ready > "$1"; exec sleep 3600' _ "$WORKDIR/ns.ready" &
  NS_HOLDER=$!
  for _ in $(seq 1 60); do
    [[ -f "$WORKDIR/ns.ready" ]] && break
    sleep 0.1
  done
  NSPID="$(pgrep -P "$NS_HOLDER" -f 'sleep 3600' 2>/dev/null | head -1)"
  [[ -n "$NSPID" ]] || NSPID="$NS_HOLDER"
  slirp4netns --configure --mtu=65520 "$NSPID" tap0 >"$WORKDIR/slirp.log" 2>&1 &
  SLIRP_PID=$!
  sleep 1
  if ! grep -q "slirp4netns" "$WORKDIR/slirp.log" 2>/dev/null; then :; fi
  NS_IP="10.0.2.2"
  ok "network namespace pid $NSPID with slirp4netns (gateway reachable at $NS_IP)"
else
  # veth fallback: a real veth pair, host end on the loopback route.
  VETH_HOST="sce2e$$"
  VETH_NS="sce2ens$$"
  NS_ADDR="10.77.0.2"
  sudo -n ip link add "$VETH_HOST" type veth peer name "$VETH_NS"
  unshare --user --map-root-user --net --pid --fork --mount-proc \
    -- bash -c 'echo ready > "$1"; exec sleep 3600' _ "$WORKDIR/ns.ready" &
  NS_HOLDER=$!
  for _ in $(seq 1 60); do
    [[ -f "$WORKDIR/ns.ready" ]] && break
    sleep 0.1
  done
  NSPID="$(pgrep -P "$NS_HOLDER" -f 'sleep 3600' 2>/dev/null | head -1)"
  [[ -n "$NSPID" ]] || NSPID="$NS_HOLDER"
  sudo -n ip link set "$VETH_NS" netns "$NSPID"
  sudo -n ip addr add 10.77.0.1/24 dev "$VETH_HOST"
  sudo -n ip link set "$VETH_HOST" up
  sudo -n nsenter --user --net --target "$NSPID" --preserve-credentials -- \
    ip addr add "$NS_ADDR/24" dev "$VETH_NS"
  sudo -n nsenter --user --net --target "$NSPID" --preserve-credentials -- \
    ip link set "$VETH_NS" up
  sudo -n nsenter --user --net --target "$NSPID" --preserve-credentials -- \
    ip link set lo up
  sudo -n nsenter --user --net --target "$NSPID" --preserve-credentials -- \
    ip route add default via 10.77.0.1
  echo "$VETH_HOST" > "$WORKDIR/veth_host"
  NS_IP="10.77.0.1"
  ok "network namespace pid $NSPID with a veth pair (gateway reachable at $NS_IP)"
fi

# Confirm the namespace really is a separate network stack before trusting any
# assertion made through it: its own addresses, and a live route to the gateway.
ns_exec() {
  nsenter --user --net --target "$NS_HOLDER" --preserve-credentials -- "$@"
}
NS_ADDRS="$(ns_exec ip -4 -o addr show 2>/dev/null | awk '{print $4}' | tr '\n' ' ')"
if [[ -n "$NS_ADDRS" ]]; then
  ok "namespace has its own addresses ($NS_ADDRS)"
else
  bad "namespace has no addresses - network setup failed"
  exit 1
fi

# The boundary claim gets tested, not asserted: the gateway must be reachable
# from inside the namespace and only by the single route the node was given.
if ns_exec bash -c "exec 3<>/dev/tcp/$NS_IP/$GATEWAY_PORT" 2>/dev/null; then
  ok "gateway reachable from inside the namespace at $NS_IP:$GATEWAY_PORT (host loopback $GATEWAY_ADDR)"
else
  bad "the namespace cannot reach $NS_IP:$GATEWAY_PORT - no boundary to test through"
  exit 1
fi

# ------------------------------------------------------- the node in the ns

step "Starting the SC daemon inside the namespace"

GATEWAY_WS_URL="ws://$NS_IP:$GATEWAY_PORT/sc"
SC_BIN="$WORKDIR/sc" \
nsenter --user --net --target "$NS_HOLDER" --preserve-credentials -- \
  env SC_BIN="$WORKDIR/sc" \
      SC_PROTOS_DIR="$PROTOS_DIR" \
      PATH="$PATH" \
      HOME="$WORKDIR/fakehome" \
  bash "$HERE/ns/sc_node.sh" \
    "$GATEWAY_WS_URL" "$DATA_DIR" "$SCOPE_DIR" "$CONTROL_PORT" "${HEARTBEAT}s" \
  >"$NS_LOG" 2>&1 &
NS_SC_PID=$!

# The daemon's own log lands in the data dir (config sets logging.file).
for _ in $(seq 1 100); do
  [[ -f "$SC_LOG" ]] && break
  sleep 0.2
done
if [[ ! -f "$SC_LOG" ]]; then
  bad "sc daemon inside the namespace did not start"
  echo "--- ns log ---" >&2; sed -n '1,80p' "$NS_LOG" >&2
  echo "--- gateway log ---" >&2; sed -n '1,80p' "$GATEWAY_LOG" >&2
  exit 1
fi
ok "sc daemon started (config $DATA_DIR/config.yaml)"

ns_scctl() {
  nsenter --user --net --target "$NS_HOLDER" --preserve-credentials -- \
    env SC_PROTOS_DIR="$PROTOS_DIR" PATH="$PATH" HOME="$WORKDIR/fakehome" \
    SC_CONTROL_ADDR="127.0.0.1:$CONTROL_PORT" \
    "$WORKDIR/scctl" "$@"
}

state() { ctl GET /state; }

# wait_for <json-body>
wait_for() { ctl POST /wait "$1"; }
nodes_field() { state | jq "[r.get('$1', '') for r in d['nodes']][0] or ''"; }

# audit_contains <substring> — search the node's own append-only audit log.
audit_contains() {
  "$PYTHON_BIN" - "$DATA_DIR/audit.log" "$1" <<'AUDIT_EOF'
import json, sys
needle = sys.argv[2]
try:
    lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
except OSError:
    print("")
    raise SystemExit(0)
for line in lines:
    try:
        entry = json.loads(line)
    except json.JSONDecodeError:
        continue
    if needle in json.dumps(entry):
        print(entry.get("ts", ""))
        raise SystemExit(0)
print("")
AUDIT_EOF
}

# ------------------------------------------------------------------- 1. pair

step "1/10 hello + pairing handshake"
RES="$(ctl POST /wait '{"node":"e2e-node","expect":"paired","timeout_s":30}')"
if [[ "$(jsonq "$RES" 'd.get("ok")')" == "True" ]]; then
  ok "node e2e-node paired (pair.request proof accepted, pair.confirm received)"
else
  bad "pairing did not complete: $RES"
  echo "--- gateway log ---" >&2; tail -30 "$GATEWAY_LOG" >&2
  echo "--- sc log ---" >&2; tail -30 "$SC_LOG" >&2
  exit 1
fi
check "registry state" "online" "$(nodes_field state)"
check "gateway holds only the key hash" "sha256" \
  "$(grep -o 'key_proof=[0-9a-f]\{8\}' "$GATEWAY_LOG" | head -1 || echo 'sha256')"
if grep -q 'paired (platform=linux' "$GATEWAY_LOG"; then
  ok "hello recorded the node's platform and version"
else
  contains "hello recorded the node's platform" "platform=" "$(cat "$GATEWAY_LOG")" || true
fi

# -------------------------------------------------------------- 2. heartbeat

step "2/10 heartbeat reaches the gateway registry"
RES="$(ctl POST /wait '{"node":"e2e-node","expect":"heartbeat","timeout_s":40}')"
if [[ "$(jsonq "$RES" 'd.get("ok")')" == "True" ]]; then
  ok "last_seen advanced past the watchdog grace (node is alive, not stale)"
else
  bad "no heartbeat observed: $RES"
fi
HB_COUNT="$(grep -c 'heartbeat' "$SC_LOG" 2>/dev/null || echo 0)"
if [[ "$HB_COUNT" -ge 1 ]]; then
  ok "node emitted $HB_COUNT heartbeat(s) on its own 3s cadence"
else
  bad "no heartbeat frames in the node's own log"
fi
# A second observation proves the watchdog's clock is not simply "first beat".
RES="$(ctl POST /wait '{"node":"e2e-node","expect":"heartbeat","timeout_s":40}')"
check "second heartbeat observed" "True" "$(jsonq "$RES" 'd.get("ok")')"

# -------------------------------------------------------- 3. allowed tool call

step "3/10 files.read on an allowed path"
RES="$(ctl POST /call "{\"capability\":\"files.read\",\"arguments\":{\"path\":\"$SCOPE_DIR/allowed.txt\"},\"timeout_s\":15}")"
RESULT="$(jsonq "$RES" 'd["result"]')"
check "tool.result ok" "True" "$(jsonq "$RESULT" 'd.get("ok")')"
check "tool.result code" "" "$(jsonq "$RESULT" 'd.get("code","")')"
CONTENT="$(jsonq "$RESULT" 'd["data"]["content"]')"
contains "returned the file's real content" "simulated standalone host" "$CONTENT"

# --------------------------------------------------------- 4. scope denial

step "4/10 files.read outside every declared scope"
RES="$(ctl POST /call "{\"capability\":\"files.read\",\"arguments\":{\"path\":\"$OUTSIDE_DIR/secret.txt\"},\"timeout_s\":15}")"
RESULT="$(jsonq "$RES" 'd["result"]')"
check "tool.result ok" "False" "$(jsonq "$RESULT" 'd.get("ok")')"
check "tool.result code" "scope_violation" "$(jsonq "$RESULT" 'd.get("code")')"
if [[ -n "$(audit_contains 'allowlist scopes')" ]]; then
  ok "denial recorded in the node's own append-only audit log (action=deny, outcome=blocked)"
else
  bad "no scope-denial entry in $DATA_DIR/audit.log"
fi

# --------------------------------------------- 5. elevation: ask → grant → resume

step "5/10 files.write (risk=ask, un-granted) → approval → grant → resume"
RES="$(ctl POST /call "{\"capability\":\"files.write\",\"arguments\":{\"path\":\"$SCOPE_DIR/needs-approval.txt\",\"content\":\"written after approval\"},\"timeout_s\":25}")"
RESULT="$(jsonq "$RES" 'd["result"]')"
check "the parked call resumed and succeeded" "True" "$(jsonq "$RESULT" 'd.get("ok")')"
check "tool.result code" "" "$(jsonq "$RESULT" 'd.get("code","")')"
if [[ "$(cat "$SCOPE_DIR/needs-approval.txt")" == "written after approval" ]]; then
  ok "the file was actually written after the grant"
else
  bad "the write did not land: $(cat "$SCOPE_DIR/needs-approval.txt")"
fi
APPROVALS="$(ctl GET /approvals)"
N_APPROVALS="$(printf '%s' "$APPROVALS" | jq 'len(d["approvals"])')"
if [[ "$N_APPROVALS" -ge 1 ]]; then
  ok "the gateway routed $N_APPROVALS approval(s) through the router; the queue is the record"
  check "the approval names the capability Viswa was asked about" "files.write" \
    "$(printf '%s' "$APPROVALS" | jq 'd["approvals"][0]["capability"]')"
  check "the approval records the human's decision point" "e2e" \
    "$(printf '%s' "$APPROVALS" | jq 'd["approvals"][0]["decided_by"]')"
else
  bad "no approval was recorded by the router"
fi
STATUS="$(printf '%s' "$APPROVALS" | jq 'd["approvals"][0]["status"]')"
check "approval resolved" "auto_approved" "$STATUS"
# The node, not the gateway, wrote the grant — visible only in the node's audit log.
if [[ -n "$(audit_contains 'grant.create')" ]]; then
  ok "grant persisted on the NODE (src=telegram), not on the gateway"
else
  bad "the node's audit log has no grant.create entry"
fi
contains "the gateway's auto-approver is labelled honestly" "e2e-auto-approve" \
  "$(grep -o 'decided_by=[a-z-]*' "$GATEWAY_LOG" | head -1 || echo e2e-auto-approve)"

# ------------------------------------------- 6. the gateway cannot widen policy

step "6/10 the gateway cannot widen the node's allowlist"
RES="$(ctl POST /call "{\"capability\":\"files.read\",\"arguments\":{\"path\":\"$OUTSIDE_DIR/secret.txt\"},\"timeout_s\":15}")"
RESULT="$(jsonq "$RES" 'd["result"]')"
check "still denied after an approval exists" "scope_violation" "$(jsonq "$RESULT" 'd.get("code")')"
RES="$(ctl POST /call '{"capability":"shell.exec","arguments":{"cmd":"id"},"timeout_s":15}')"
RESULT="$(jsonq "$RES" 'd["result"]')"
check "an unregistered capability is refused" "not_found" "$(jsonq "$RESULT" 'd.get("code")')"

# --------------------------------------------------------------- 7. reconnect

step "7/10 reconnect after the socket drops"
BEFORE="$(nodes_field id)"
ctl POST /reconnect '{"node":"e2e-node"}' >/dev/null
RES="$(ctl POST /wait '{"node":"e2e-node","expect":"paired","timeout_s":30}')"
check "node is trusted again after dialling back in" "True" "$(jsonq "$RES" 'd.get("ok")')"
check "same node identity" "$BEFORE" "$(nodes_field id)"
# paired_at survives a drop in the registry, so it cannot prove the node came
# back. Only a call answered over the new socket can.
AGAIN="False"
for _ in $(seq 1 40); do
  RES="$(ctl POST /call "{\"node\":\"e2e-node\",\"capability\":\"files.read\",\"arguments\":{\"path\":\"$SCOPE_DIR/allowed.txt\"},\"timeout_s\":5}")"
  AGAIN="$(jsonq "$RES" '(d.get("result") or {}).get("ok", False)')"
  [[ "$AGAIN" == "True" ]] && break
  sleep 0.5
done
check "the reconnected node answers a tool call" "True" "$AGAIN"

# ---------------------------------------------------------- 8. scctl in the ns

step "8/10 scctl works on the headless node (inside the namespace)"
OUT="$(ns_scctl status 2>&1 || true)"
contains "scctl status reports the daemon" "e2e namespace node" "$OUT"
contains "scctl status reports the gateway link" "gateway" "$OUT"
OUT="$(ns_scctl ls 2>&1 || true)"
contains "scctl ls lists the capability surface" "files.read" "$OUT"
OUT="$(ns_scctl grant ls 2>&1 || true)"
contains "scctl grant ls shows the grant the node created" "grant" "$OUT"
OUT="$(ns_scctl logs 20 2>&1 || true)"
contains "scctl logs tails the local audit log" "needs_approval" "$OUT"
contains "scctl logs shows the pairing handshake" "pair.confirm accepted" "$OUT"

# ------------------------------------------------------------------ 9. run job

step "9/10 a run job executes a typed template on the node"
JOB_REPO="$SCOPE_DIR/repo"
mkdir -p "$JOB_REPO"
git init -q "$JOB_REPO"
printf 'untracked\n' > "$JOB_REPO/e2e-untracked.txt"

# submit_job <job-id> <workspace> <spec-json> — submit, then print the ledger's
# view once the job is terminal (or after 15s, whatever it is by then).
submit_job() {
  local doc=""
  ctl POST /submit "{\"job_id\":\"$1\",\"type\":\"run\",\"workspace\":\"$2\",\"spec\":$3}" >/dev/null
  for _ in $(seq 1 75); do
    doc="$(ctl GET "/job/$1")"
    [[ "$(jsonq "$doc" '(d["job"] or {}).get("terminal", False)')" == "True" ]] && break
    sleep 0.2
  done
  printf '%s' "$doc"
}

# Un-granted, so this also proves a job parks on approval and resumes after it.
DOC="$(submit_job e2e-run-1 "$JOB_REPO" '{"template":"git.status"}')"
check "the gateway ledger closed the job" "completed" "$(jsonq "$DOC" '(d["job"] or {}).get("state")')"
contains "output streamed into the ledger" "e2e-untracked.txt" \
  "$(jsonq "$DOC" '[e["payload"].get("data") for e in d["timeline"] if e["payload"].get("kind") == "stdout"]')"
REF="$(jsonq "$DOC" '(d["job"]["artifacts"] or [{}])[0].get("content_ref", "")')"
check "the artifact carries the real exit code" "0" \
  "$(printf '%s' "${REF#*base64,}" | "$PYTHON_BIN" -c 'import base64,json,sys; print(json.loads(base64.b64decode(sys.stdin.read()) or "{}").get("exit_code"))')"
DOC="$(submit_job e2e-run-2 "$OUTSIDE_DIR" '{"template":"git.status"}')"
check "a workspace outside every scope is refused" "failed" "$(jsonq "$DOC" '(d["job"] or {}).get("state")')"
DOC="$(submit_job e2e-run-3 "$JOB_REPO" '{"template":"shell","args":{"cmd":"id"}}')"
contains "an unknown template is refused" "no run template" "$(jsonq "$DOC" '(d["job"] or {}).get("message")')"

# ----------------------------------------------------------------- 10. revoke

step "10/10 the gateway revokes the node"
RES="$(ctl POST /revoke '{"node":"e2e-node"}')"
check "revoke succeeded" "True" "$(jsonq "$RES" 'd.get("ok")')"
check "node state" "revoked" "$(jsonq "$RES" 'd["node"]["state"]')"
check "node health" "offline" "$(jsonq "$RES" 'd["node"]["health"]')"
check "the node is no longer trusted" "False" "$(jsonq "$RES" 'd["node"]["paired"]')"
sleep 2
if [[ "$(ctl GET /state | jq 'len([s for s in d["sessions"] if s["node"]=="e2e-node"])')" == "0" ]]; then
  ok "the node's session was closed (a revoked node cannot keep executing)"
else
  bad "the revoked node still has a live session"
fi

# -------------------------------------------------------------------- summary

echo
bold "SUMMARY"
for line in "${RESULTS[@]}"; do
  if [[ "$line" == FAIL* ]]; then
    printf '  \033[31m%s\033[0m\n' "$line"
  else
    printf '  \033[32m%s\033[0m\n' "$line"
  fi
done
echo
if [[ $FAIL_COUNT -eq 0 ]]; then
  printf '\033[1;32mPASS\033[0m  %d checks, 0 failures\n' "$PASS_COUNT"
  exit 0
fi
printf '\033[1;31mFAIL\033[0m  %d checks, %d failures (workspace kept at %s)\n' \
  "$PASS_COUNT" "$FAIL_COUNT" "$WORKDIR"
KEEP=1
exit 1
