#!/usr/bin/env bash
# Builds rewrap from the action's own source (used when no release matches).
set -euo pipefail
out="${RUNNER_TEMP:-/tmp}/rewrap-bin"
mkdir -p "$out"
exe=rewrap
[ "${RUNNER_OS:-}" = Windows ] && exe=rewrap.exe
(cd "$GITHUB_ACTION_PATH" && go build -trimpath -o "$out/$exe" ./cmd/rewrap)
echo "$out" >> "$GITHUB_PATH"
echo "Built rewrap from source."
