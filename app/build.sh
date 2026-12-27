#!/usr/bin/env bash
# Builds "Sarathy Client.app". Needs Go, Rust and Node (for the Tauri bundler).
# Extra arguments go to `tauri build`, for example: ./build.sh --debug
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
target="$(rustc -vV | sed -n 's/^host: //p')"
mkdir -p binaries
(cd ../sc && go build -trimpath -o "../app/binaries/sc-$target" ./cmd/sc)
exec npx --yes @tauri-apps/cli@2.11.5 build "$@"
