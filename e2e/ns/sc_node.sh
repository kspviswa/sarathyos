#!/bin/bash
# Run inside the simulated standalone host.
#
# Started by run_e2e.sh via:
#   unshare --user --map-root-user --net --pid --fork --mount-proc -- this.sh
#
# The namespace gives this process its own network stack, PID namespace and mount
# namespace, so the SC daemon genuinely cannot see the host's loopback, its
# processes or its filesystem. slirp4netns (started by the parent, from outside)
# gives it one route out — 10.0.2.2, which is the host's loopback — and nothing
# else. That is the shape of a real remote host as far as the daemon is
# concerned: one dial-out path, no inbound.
#
# Args: <gateway-ws-url> <data-dir> <scope-dir> <control-port> <heartbeat-seconds>
set -euo pipefail

GATEWAY_URL="${1:?gateway url}"
DATA_DIR="${2:?data dir}"
SCOPE_DIR="${3:?scope dir}"
CONTROL_PORT="${4:-17871}"
HEARTBEAT="${5:-3s}"

WORKSPACE="$(mktemp -d "${TMPDIR:-/tmp}/sc-e2e-ws.XXXXXX")"

# ---------------------------------------------------------------- fixtures
mkdir -p "$DATA_DIR" "$SCOPE_DIR"
# The "inside scope" file the read assertion must succeed on.
printf 'hello from the simulated standalone host\n' > "$SCOPE_DIR/allowed.txt"
# A file deliberately outside every scope.
printf 'this must never be readable\n' > "$DATA_DIR/private.txt"
# Something for the un-granted 'ask' capability to write.
printf 'placeholder\n' > "$SCOPE_DIR/needs-approval.txt"

# A node-local service so svc.register has something real to be refused for.
cat > "$DATA_DIR/config.yaml" <<YAML
node:
  id: e2e-node
  name: e2e namespace node

gateway:
  url: "$GATEWAY_URL"
  # The E2E heartbeat is faster than the production 30s so the harness can assert
  # liveness without a 30s wait. The frame itself is unchanged.
  heartbeat_interval: "$HEARTBEAT"
  watchdog_grace: 1m
  dial_timeout: 5s

control:
  # Loopback only (spec section 8.5) — and inside this namespace "loopback" means
  # the namespace's own loopback, which the host cannot reach. run_e2e.sh queries
  # it with `nsenter` + scctl, which is also the proof that scctl works on a
  # headless node.
  enabled: true
  host: 127.0.0.1
  port: $CONTROL_PORT

scopes:
  - "$SCOPE_DIR"

services:
  - name: searxng
    port: 8888
    type: http

policy:
  default_risk: ask

paths:
  data_dir: "$DATA_DIR"

logging:
  level: INFO
  file: "$DATA_DIR/sc.log"
YAML

# A file outside every declared scope, for the scope-denial assertion.
printf 'outside the declared scope\n' > "$DATA_DIR/secret.txt"

export SC_PROTOS_DIR="${SC_PROTOS_DIR:-}"
export SC_CONFIG="$DATA_DIR/config.yaml"
export SC_DATA_DIR="$DATA_DIR"

echo "[ns] starting sc daemon (gateway=$GATEWAY_URL, data=$DATA_DIR)" >&2

# Keep the workspace around for the parent to assert on via scctl-independent
# checks; it lives under the data dir so cleanup is one directory.
echo "$WORKSPACE" > "$DATA_DIR/.ns_workspace"

exec "$SC_BIN" run --config "$DATA_DIR/config.yaml" --data-dir "$DATA_DIR"
