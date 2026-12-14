#!/usr/bin/env bash
# High-availability test: two rewrap-servers share one PostgreSQL database
# behind a load balancer that health-checks them, with a real rewrap-agent
# connected through it. Each server in turn is stopped mid-run; the agent's
# scans keep completing through the other, every job runs exactly once,
# and the audit log, written by both servers, stays one valid chain.
#   REWRAP_TEST_POSTGRES=postgres://... scripts/test-ha.sh <bin dir with rewrap, rewrap-server, rewrap-agent>
set -euo pipefail
bindir=$(cd "$1" && pwd)
: "${REWRAP_TEST_POSTGRES:?set REWRAP_TEST_POSTGRES to a PostgreSQL server URL}"
work=$(mktemp -d)
name=rewrap_ha_$$
declare -A pid
cleanup() {
  for p in "${pid[@]}"; do kill "$p" 2>/dev/null || true; done
  psql "$REWRAP_TEST_POSTGRES" -qc "DROP DATABASE IF EXISTS $name WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; for f in "$work"/*.log; do echo "== $f"; tail -20 "$f"; done; exit 1; }

psql "$REWRAP_TEST_POSTGRES" -qc "CREATE DATABASE $name"
db=$(python3 -c 'import sys, urllib.parse as u; p = u.urlparse(sys.argv[1]); print(u.urlunparse(p._replace(path="/" + sys.argv[2])))' "$REWRAP_TEST_POSTGRES" "$name")
openssl rand -hex 32 >"$work/audit.key"; chmod 600 "$work/audit.key" # every server gets the same key
export REWRAP_ADMIN_TOKEN=ha-$(openssl rand -hex 16)

server() { # server a|b
  local port=$([ "$1" = a ] && echo 18501 || echo 18502)
  "$bindir/rewrap-server" --addr "127.0.0.1:$port" --db "$db" --audit-key "$work/audit.key" >>"$work/server-$1.log" 2>&1 &
  pid[server-$1]=$!
  for _ in $(seq 50); do
    if curl -fs "127.0.0.1:$port/healthz" >/dev/null 2>&1; then
      sleep 2 # the load balancer checks health every second
      return
    fi
    sleep 0.2
  done
  fail "server $1 did not start"
}
stop() { kill "${pid[$1]}"; wait "${pid[$1]}" 2>/dev/null || true; unset "pid[$1]"; }
api() { curl -fsS -X "$1" -H "Authorization: Bearer $REWRAP_ADMIN_TOKEN" -H 'Content-Type: application/json' ${3:+--data "$3"} "127.0.0.1:18500$2"; }
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }

server a
server b
(cd "$(dirname "$0")/.." && go run ./scripts/halb -listen 127.0.0.1:18500 http://127.0.0.1:18501 http://127.0.0.1:18502) >"$work/lb.log" 2>&1 &
pid[lb]=$!
for _ in $(seq 100); do curl -fs 127.0.0.1:18500/healthz >/dev/null 2>&1 && break; sleep 0.2; done

# A real agent, through the load balancer.
"$bindir/rewrap" demo "$work/data" >/dev/null
agent=$(api POST /api/v1/agents '{"name":"edge-1"}')
id=$(echo "$agent" | field '["id"]')
cat >"$work/agent.json" <<EOF
{"server": "http://127.0.0.1:18500", "sources": ["$work/data"], "poll_interval": "1s", "state_dir": "$work/state"}
EOF
REWRAP_AGENT_TOKEN=$(echo "$agent" | field '["token"]') "$bindir/rewrap-agent" --config "$work/agent.json" >"$work/agent.log" 2>&1 &
pid[agent]=$!

scan_and_wait() { # scan_and_wait <label>: queue a scan, wait until it is done
  local job
  for _ in $(seq 50); do
    job=$(api POST /api/v1/jobs "{\"kind\":\"scan\",\"agent_id\":\"$id\",\"location\":\"$work/data\"}" 2>/dev/null | field '["id"]' 2>/dev/null) && break
    sleep 0.2 # the agent's first heartbeat registers its sources
  done
  [ -n "$job" ] || fail "$1: could not queue a scan"
  for _ in $(seq 150); do
    st=$(api GET /api/v1/jobs | python3 -c "import json,sys; print(next((j['status'] for j in json.load(sys.stdin) if j['id']=='$job'), ''))" 2>/dev/null) || st=unreachable
    [ "$st" = done ] && { echo "$1: scan done"; return; }
    [ "$st" = failed ] && fail "$1: scan failed"
    sleep 0.2
  done
  fail "$1: scan not done in 30 s (status $st)"
}

scan_and_wait "both servers up"
stop server-a
scan_and_wait "server a stopped"
server a
stop server-b
scan_and_wait "server b stopped"
server b

# Scans queued in a burst while a server goes down mid-way all run once.
for i in 1 2 3 4 5; do api POST /api/v1/jobs "{\"kind\":\"scan\",\"agent_id\":\"$id\",\"location\":\"$work/data\"}" >/dev/null; done
sleep 1
stop server-a
for _ in $(seq 200); do
  left=$(api GET /api/v1/jobs | python3 -c "import json,sys; print(sum(j['status'] in ('queued','running') for j in json.load(sys.stdin)))" 2>/dev/null) || left=unreachable
  [ "$left" = 0 ] && break
  sleep 0.3
done
[ "$left" = 0 ] || fail "$left jobs never finished after a server stopped"
jobs=$(api GET /api/v1/jobs)
total=$(echo "$jobs" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")
done_=$(echo "$jobs" | python3 -c "import json,sys; print(sum(j['status']=='done' for j in json.load(sys.stdin)))")
[ "$total" = 8 ] && [ "$done_" = 8 ] || fail "want 8 jobs done, got $done_ of $total"
claims=$(psql "$db" -tAc "SELECT COUNT(*) FROM audit WHERE action = 'job.complete'")
[ "$claims" = 8 ] || fail "$claims job completions recorded, want 8 (a job ran twice)"
server a

for p in 18501 18502; do
  grep -q '"valid":true' <<<"$(curl -fsS -H "Authorization: Bearer $REWRAP_ADMIN_TOKEN" "127.0.0.1:$p/api/v1/audit/verify")" || fail "audit log does not verify on $p"
done
echo "high-availability test passed: scans kept completing with either server down, each job ran once, one valid audit log"
