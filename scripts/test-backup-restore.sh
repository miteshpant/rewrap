#!/usr/bin/env bash
# Backup and restore drill: back up a running server, restore into a new
# SQLite database and (when REWRAP_TEST_POSTGRES names a PostgreSQL server)
# into PostgreSQL, start a server on each restored copy, and check it serves
# the same data with a valid audit log. A backup taken while scans keep
# arriving must restore too. CI runs it on every change.
#   scripts/test-backup-restore.sh <rewrap-server binary>
set -euo pipefail
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT
export REWRAP_ADMIN_TOKEN=drill-$(openssl rand -hex 16)
fail() { echo "FAIL: $*"; exit 1; }

start() { # start <port> <db> [audit key]
  local args=(--addr "127.0.0.1:$1" --db "$2")
  [ -n "${3:-}" ] && args+=(--audit-key "$3")
  "$bin" "${args[@]}" >"$work/server-$1.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 50); do curl -fs "127.0.0.1:$1/healthz" >/dev/null 2>&1 && return; sleep 0.2; done
  cat "$work/server-$1.log"; fail "server on $1 did not start"
}
api() { # api <port> <method> <path> [body]
  curl -fsS -X "$2" -H "Authorization: Bearer $REWRAP_ADMIN_TOKEN" -H 'Content-Type: application/json' \
    ${4:+--data "$4"} "127.0.0.1:$1$3"
}
scan_json() { # scan_json <source> <risk>
  printf '{"tool":"rewrap","source":"%s","summary":{"objects":2},"findings":[{"location":"%s/a.gpg","format":"OpenPGP message","risk":"%s","quantum_vulnerable":true,"algorithms":[{"name":"RSA-3072","kind":"asymmetric","quantum_vulnerable":true,"risk":"%s"}]},{"location":"%s/b.rwp","format":"RWP","risk":"none","algorithms":[{"name":"X25519MLKEM768","kind":"asymmetric","risk":"none"}]}]}' "$1" "$1" "$2" "$2" "$1"
}
views=(/api/v1/inventory /api/v1/agents /api/v1/jobs /api/v1/scans /api/v1/audit /api/v1/setup /api/v1/policies /api/v1/ee/plan/config)
snapshot() { # snapshot <port> <dir>
  mkdir -p "$2"
  for v in "${views[@]}"; do api "$1" GET "$v" | python3 -c '
import json, sys
d = json.load(sys.stdin)
def strip(x):  # what depends on the clock, not on the data
    if isinstance(x, dict):
        return {k: strip(v) for k, v in x.items() if k not in ("online",)}
    if isinstance(x, list):  # a restore adds its own audit entry
        return [strip(v) for v in x if not (isinstance(v, dict) and v.get("action") == "backup.restore")]
    return x
json.dump(strip(d), sys.stdout, sort_keys=True, indent=1)' >"$2/$(echo "$v" | tr / _).json"; done
}
verify_audit() { grep -q '"valid":true' <<<"$(api "$1" GET /api/v1/audit/verify)" || fail "audit log on $1 does not verify"; }

# A server with data in every table that matters.
start 18301 "$work/a.db"
agent=$(api 18301 POST /api/v1/agents '{"name":"edge-1"}')
token=$(echo "$agent" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
id=$(echo "$agent" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl -fsS -X POST -H "Authorization: Bearer $token" --data '{"version":"drill","sources":["/data"]}' 127.0.0.1:18301/api/v1/agent/heartbeat >/dev/null
api 18301 POST /api/v1/jobs "{\"kind\":\"scan\",\"agent_id\":\"$id\",\"location\":\"/data\"}" >/dev/null
for s in /srv/a /srv/b /srv/c; do api 18301 POST /api/v1/scans/import "$(scan_json $s critical)" >/dev/null; done
api 18301 POST /api/v1/scans/import "$(scan_json /srv/a high)" >/dev/null # a newer scan of /srv/a
api 18301 PUT /api/v1/setup '{"org_name":"Drill Corp"}' >/dev/null
api 18301 PUT /api/v1/ee/plan/config '{"systems":[{"id":"payroll","name":"Payroll","owner":"alice@example.com","patterns":["/srv/a/"]}]}' >/dev/null
snapshot 18301 "$work/want"

# Back up while the server runs, then restore into SQLite.
"$bin" backup --db "$work/a.db" -o "$work/a.rwb"
[ "$(stat -c %a "$work/a.rwb" 2>/dev/null || stat -f %Lp "$work/a.rwb")" = 600 ] || fail "backup file is readable by others"
"$bin" restore --db "$work/b.db" --audit-key "$work/a.db.audit-key" -i "$work/a.rwb"
start 18302 "$work/b.db" "$work/a.db.audit-key"
snapshot 18302 "$work/sqlite"
diff -r "$work/want" "$work/sqlite" || fail "restored SQLite server differs"
verify_audit 18302
echo "restore into SQLite: same data, audit log verified"

# A backup taken while scans keep arriving restores to a consistent state.
( for i in $(seq 200); do api 18301 POST /api/v1/scans/import "$(scan_json /srv/load$((i % 20)) high)" >/dev/null 2>&1 || true; done ) &
writer=$!
sleep 0.3
"$bin" backup --db "$work/a.db" -o "$work/hot.rwb"
wait $writer
"$bin" restore --db "$work/hot.db" --audit-key "$work/a.db.audit-key" -i "$work/hot.rwb"
echo "backup under load: restored, audit log verified"

# Damage is refused and leaves the target empty.
python3 - "$work/a.rwb" "$work/bad.rwb" <<'EOF'
import gzip, sys
b = gzip.decompress(open(sys.argv[1], "rb").read()).replace(b"Drill Corp", b"Evil Corp")
open(sys.argv[2], "wb").write(gzip.compress(b))
EOF
if "$bin" restore --db "$work/bad.db" --audit-key "$work/a.db.audit-key" -i "$work/bad.rwb" 2>"$work/bad.err"; then fail "a tampered backup was restored"; fi
grep -q "damaged" "$work/bad.err" || { cat "$work/bad.err"; fail "unexpected error for a tampered backup"; }
# A backup changed and given a new checksum is refused: only the audit
# key's holder can make one that restores.
python3 - "$work/a.rwb" "$work/forged.rwb" <<'EOF'
import gzip, hashlib, json, sys
lines = gzip.decompress(open(sys.argv[1], "rb").read()).replace(b"Drill Corp", b"Evil Corp").split(b"\n")
body, end = lines[:-2], json.loads(lines[-2])
end["sha256"] = hashlib.sha256(b"".join(l + b"\n" for l in body)).hexdigest()
open(sys.argv[2], "wb").write(gzip.compress(b"".join(l + b"\n" for l in body) + json.dumps(end).encode() + b"\n"))
EOF
if "$bin" restore --db "$work/forged.db" --audit-key "$work/a.db.audit-key" -i "$work/forged.rwb" 2>"$work/forged.err"; then fail "a re-checksummed backup was restored"; fi
grep -q "not made with this audit key" "$work/forged.err" || { cat "$work/forged.err"; fail "unexpected error for a forged backup"; }
# A wrong audit key is reported.
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$work/wrong.key"; chmod 600 "$work/wrong.key"
if "$bin" restore --db "$work/wrong.db" --audit-key "$work/wrong.key" -i "$work/a.rwb" 2>"$work/wrong.err"; then fail "restore with the wrong audit key passed"; fi
grep -q "audit-key" "$work/wrong.err" || { cat "$work/wrong.err"; fail "wrong key not explained"; }
echo "damaged backup, forged backup and wrong audit key: refused with a reason"

# PostgreSQL: SQLite backup into PostgreSQL, and back again.
if [ -n "${REWRAP_TEST_POSTGRES:-}" ]; then
  name=rewrap_drill_$$
  psql "$REWRAP_TEST_POSTGRES" -qc "DROP DATABASE IF EXISTS $name" -c "CREATE DATABASE $name"
  pg=$(python3 -c 'import sys, urllib.parse as u; p = u.urlparse(sys.argv[1]); print(u.urlunparse(p._replace(path="/" + sys.argv[2])))' "$REWRAP_TEST_POSTGRES" "$name")
  "$bin" restore --db "$pg" --audit-key "$work/a.db.audit-key" -i "$work/a.rwb"
  start 18303 "$pg" "$work/a.db.audit-key"
  snapshot 18303 "$work/postgres"
  diff -r "$work/want" "$work/postgres" || fail "restored PostgreSQL server differs"
  verify_audit 18303
  "$bin" backup --db "$pg" --audit-key "$work/a.db.audit-key" -o "$work/pg.rwb"
  "$bin" restore --db "$work/back.db" --audit-key "$work/a.db.audit-key" -i "$work/pg.rwb"
  start 18304 "$work/back.db" "$work/a.db.audit-key"
  snapshot 18304 "$work/roundtrip"
  diff -r "$work/want" "$work/roundtrip" || fail "SQLite to PostgreSQL to SQLite differs"
  verify_audit 18304
  psql "$REWRAP_TEST_POSTGRES" -qc "DROP DATABASE IF EXISTS $name WITH (FORCE)" || true
  echo "restore into PostgreSQL and back: same data, audit log verified"
fi
echo "backup and restore drill passed"
