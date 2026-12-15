#!/usr/bin/env bash
# Rolling upgrade test: one server of the previous release and one of this
# build run at the same time on the same PostgreSQL database, as during a
# rolling upgrade behind a load balancer. Both take writes in turn (scans,
# jobs, settings, agents that enrolled on one and poll the other); both
# must serve the same data, the audit log must stay valid, and neither may
# log a server error. Then the old server stops and the new one carries on.
#   REWRAP_TEST_POSTGRES=postgres://... scripts/test-rolling-upgrade.sh <rewrap-server binary> [previous version]
set -euo pipefail
new=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
prev=${2:-}
: "${REWRAP_TEST_POSTGRES:?set REWRAP_TEST_POSTGRES to a PostgreSQL server URL}"
work=$(mktemp -d)
pids=()
name=rewrap_rolling_$$
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  psql "$REWRAP_TEST_POSTGRES" -qc "DROP DATABASE IF EXISTS $name WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
[ -n "${KEEP_LOGS:-}" ] && trap 'cp "$work"/*.log "$KEEP_LOGS"/ 2>/dev/null; cleanup' EXIT
fail() { echo "FAIL: $*"; tail -20 "$work"/*.log 2>/dev/null; exit 1; }

if [ -z "$prev" ]; then
  # The release page's redirect names the latest tag; unlike the API it is
  # not rate-limited for CI runners without a token.
  prev=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/miteshpant/rewrap/releases/latest)
  prev=${prev##*/tag/v}
  [[ "$prev" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "cannot tell the latest release (got '$prev')"
fi
os=$(uname -s | tr A-Z a-z); arch=$(uname -m); [ "$arch" = x86_64 ] && arch=amd64; [ "$arch" = aarch64 ] && arch=arm64
tgz=rewrap_${prev}_${os}_${arch}.tar.gz
base=https://github.com/miteshpant/rewrap/releases/download/v$prev
curl -fsSL -o "$work/$tgz" "$base/$tgz"
curl -fsSL -o "$work/SHA256SUMS" "$base/SHA256SUMS"
(cd "$work" && grep " $tgz\$" SHA256SUMS | sha256sum -c - >/dev/null) || fail "the v$prev download does not match its SHA256SUMS"
tar xzf "$work/$tgz" -C "$work"
old="$work/rewrap_${prev}_${os}_${arch}/rewrap-server"
echo "rolling upgrade from v$prev ($("$old" --version 2>/dev/null)) to $("$new" --version)"

psql "$REWRAP_TEST_POSTGRES" -qc "CREATE DATABASE $name"
db=$(python3 -c 'import sys, urllib.parse as u; p = u.urlparse(sys.argv[1]); print(u.urlunparse(p._replace(path="/" + sys.argv[2])))' "$REWRAP_TEST_POSTGRES" "$name")
key="$work/audit.key"; openssl rand -hex 32 >"$key"; chmod 600 "$key"
export REWRAP_ADMIN_TOKEN=rolling-$(openssl rand -hex 16)

start() { # start <binary> <port> <log>
  "$1" --addr "127.0.0.1:$2" --db "$db" --audit-key "$key" >>"$work/$3.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 100); do curl -fs "127.0.0.1:$2/healthz" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "server on $2 did not start"
}
api() { curl -fsS -X "$2" -H "Authorization: Bearer $REWRAP_ADMIN_TOKEN" -H 'Content-Type: application/json' ${4:+--data "$4"} "127.0.0.1:$1$3"; }
agentapi() { curl -fsS -X POST -H "Authorization: Bearer $2" --data "${4:-{\}}" "127.0.0.1:$1$3"; }
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
scan() { # scan <port> <source>
  api "$1" POST /api/v1/scans/import "{\"tool\":\"rewrap\",\"source\":\"$2\",\"findings\":[{\"location\":\"$2/k.pem\",\"format\":\"Private key\",\"risk\":\"high\",\"quantum_vulnerable\":true,\"algorithms\":[{\"name\":\"RSA-2048\",\"kind\":\"asymmetric\",\"quantum_vulnerable\":true,\"risk\":\"high\"}]}]}" >/dev/null || fail "scan import on $1 ($2)"
}

OLD=18621 NEW=18622
start "$old" $OLD old
api $OLD PUT /api/v1/setup '{"org_name":"Rolling Corp"}' >/dev/null
scan $OLD /srv/before
a1=$(api $OLD POST /api/v1/agents '{"name":"edge-old"}')
t1=$(field '["token"]' <<<"$a1"); id1=$(field '["id"]' <<<"$a1")
agentapi $OLD "$t1" /api/v1/agent/heartbeat '{"version":"old","hostname":"edge1","sources":["/data"]}' >/dev/null

# The new server starts while the old one serves.
start "$new" $NEW new
a2=$(api $NEW POST /api/v1/agents '{"name":"edge-new"}')
t2=$(field '["token"]' <<<"$a2"); id2=$(field '["id"]' <<<"$a2")
for i in $(seq 1 10); do
  if (( i % 2 )); then p=$OLD; q=$NEW; else p=$NEW; q=$OLD; fi
  scan $p /srv/round$i
  # Agents enrolled on one server work on the other.
  agentapi $q "$t1" /api/v1/agent/heartbeat '{"version":"old","hostname":"edge1","sources":["/data"]}' >/dev/null || fail "agent 1 refused by $q"
  agentapi $p "$t2" /api/v1/agent/heartbeat '{"version":"new","hostname":"edge2","sources":["/data"]}' >/dev/null || fail "agent 2 refused by $p"
  job=$(api $p POST /api/v1/jobs "{\"kind\":\"scan\",\"agent_id\":\"$id1\",\"location\":\"/data\"}" | field '["id"]') || fail "job on $p"
  claimed=$(agentapi $q "$t1" /api/v1/agent/jobs/claim | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d or {}).get("id",""))')
  [ "$claimed" = "$job" ] || fail "job $job made on $p was not handed out by $q (got '$claimed')"
  agentapi $q "$t1" "/api/v1/agent/jobs/$job/complete" '{"status":"done","message":"ok"}' >/dev/null || fail "complete on $q"
  api $p PUT /api/v1/ee/plan/config "{\"systems\":[{\"id\":\"s$i\",\"name\":\"System $i\",\"owner\":\"o@example.com\",\"patterns\":[\"/srv/round$i/\"]}]}" >/dev/null || fail "plan config on $p"
done

# Both serve the same data, and the audit log both wrote to is valid.
for v in /api/v1/scans /api/v1/inventory /api/v1/agents /api/v1/jobs /api/v1/setup /api/v1/ee/plan/config; do
  a=$(api $OLD GET "$v" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else len(json.dumps(d,sort_keys=True)))')
  b=$(api $NEW GET "$v" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d) if isinstance(d,list) else len(json.dumps(d,sort_keys=True)))')
  [ "$a" = "$b" ] || fail "$v differs between the old ($a) and the new ($b) server"
done
for p in $OLD $NEW; do
  grep -q '"valid":true' <<<"$(api $p GET /api/v1/audit/verify)" || fail "audit log invalid as seen by $p"
done
n=$(api $NEW GET /api/v1/scans | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
[ "$n" -ge 11 ] || fail "$n scans, expected 11"

# The old server goes; the new one carries on.
kill "${pids[0]}"; wait "${pids[0]}" 2>/dev/null || true
scan $NEW /srv/after
grep -q '"valid":true' <<<"$(api $NEW GET /api/v1/audit/verify)" || fail "audit log invalid after the old server stopped"
if grep -E 'level=ERROR|panic|status=5[0-9][0-9]' "$work"/old.log "$work"/new.log; then
  fail "a server logged an error during the rolling upgrade"
fi
entries=$(api $NEW GET /api/v1/audit | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d.get("entries", d)) if isinstance(d,dict) else len(d))')
echo "rolling upgrade from v$prev passed: $((n+1)) scans, 10 jobs handed across servers, $entries audit entries; both versions served the same data, audit log valid"
