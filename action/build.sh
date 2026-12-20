#!/usr/bin/env bash
# Builds the read-only rewrap-scanner from the action's own source (used
# when no release matches).
set -euo pipefail
out="${RUNNER_TEMP:-/tmp}/rewrap-bin"
mkdir -p "$out"
exe=rewrap-scanner
[ "${RUNNER_OS:-}" = Windows ] && exe=rewrap-scanner.exe
(cd "$GITHUB_ACTION_PATH" && go build -trimpath -tags rewrap_scanner -o "$out/$exe" ./cmd/rewrap)
echo "$out" >> "$GITHUB_PATH"
echo "REWRAP_BIN=rewrap-scanner" >> "${GITHUB_ENV:-/dev/null}"
echo "Built rewrap-scanner from source."
