#!/usr/bin/env bash
# A small load test of the control plane on PostgreSQL, as a regression
# gate: 200 agents polling every 5 seconds, 200,000 objects scanned twice,
# people using the UI, and a ticket sync over the whole inventory. It fails
# on any error, if the inventory is wrong, if a ticket sync fails, if
# the server's memory passes 512 MB, or if agents wait more than a second.
# docs/scale.md has the full-size run (10 million objects, 1,000 agents).
#   REWRAP_TEST_POSTGRES=postgres://... scripts/test-load.sh <rewrap-server binary>
# Run it from the repository root. The defaults are CI's gate; for a bigger
# run set LOAD_AGENTS, LOAD_OBJECTS, LOAD_USERS, LOAD_SPREAD, LOAD_STEADY,
# and the limits LOAD_MAX_MEM_MB and LOAD_MAX_P99_MS (docs/local-testing.md
# has sizes for a laptop). LOAD_RESULTS keeps the results as JSON.
set -euo pipefail
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
: "${REWRAP_TEST_POSTGRES:?set REWRAP_TEST_POSTGRES to a PostgreSQL server URL}"
work=$(mktemp -d)
name=rewrap_load_$$
psql "$REWRAP_TEST_POSTGRES" -qc "CREATE DATABASE $name"
pg=$(python3 -c 'import sys, urllib.parse as u; p = u.urlparse(sys.argv[1]); print(u.urlunparse(p._replace(path="/" + sys.argv[2])))' "$REWRAP_TEST_POSTGRES" "$name")
openssl rand -hex 32 >"$work/audit.key"; chmod 600 "$work/audit.key"
export REWRAP_ADMIN_TOKEN=load-$(openssl rand -hex 16)
"$bin" --addr 127.0.0.1:18400 --db "$pg" --audit-key "$work/audit.key" >"$work/server.log" 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true; psql "$REWRAP_TEST_POSTGRES" -qc "DROP DATABASE IF EXISTS $name WITH (FORCE)" || true; rm -rf "$work"' EXIT
for _ in $(seq 50); do curl -fs 127.0.0.1:18400/healthz >/dev/null 2>&1 && break; sleep 0.2; done
go run ./scripts/loadtest -server http://127.0.0.1:18400 -server-pid $pid -label "${LOAD_LABEL:-ci}" \
  -agents "${LOAD_AGENTS:-200}" -objects "${LOAD_OBJECTS:-200000}" -rounds 2 -poll 5s \
  -spread "${LOAD_SPREAD:-20s}" -steady "${LOAD_STEADY:-30s}" -users "${LOAD_USERS:-5}" \
  -max-mem-mb "${LOAD_MAX_MEM_MB:-512}" -max-agent-p99-ms "${LOAD_MAX_P99_MS:-1000}" -tickets \
  -out "${LOAD_RESULTS:-$work/results.json}"
