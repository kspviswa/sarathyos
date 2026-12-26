#!/usr/bin/env bash
# End-to-end run: the real sc program against the mock gateway, over a real socket.
# Extra arguments go to `go test`, for example: ./e2e/run_e2e.sh -run Pairing -v
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../sc"
exec go test -count=1 ./e2e "$@"
