#!/usr/bin/env bash
# Upgrade test: a database written by the previous release keeps working
# under this build. The previous release's rewrap-server (downloaded from
# GitHub, checked against its SHA256SUMS) stores agents, jobs, scans,
# settings, applications and audit entries; this build starts on the same
# database and audit key and must serve everything as before (new fields
# may appear, none may go), keep the audit log valid, and accept new
# writes. PostgreSQL too when REWRAP_TEST_POSTGRES is set.
#   scripts/test-upgrade.sh <rewrap-server binary> [previous version, default: the latest release]
set -euo pipefail
new=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
prev=${2:-}
work=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; tail -20 "$work"/*.log 2>/dev/null; exit 1; }

os=$(uname -s | tr A-Z a-z); arch=$(uname -m); [ "$arch" = x86_64 ] && arch=amd64; [ "$arch" = aarch64 ] && arch=arm64
if [ -z "$prev" ]; then
  # The newest release whose files are published. On release day "latest"
  # can name a release whose assets are still uploading, so the releases
  # are tried newest first and the first with its archive and SHA256SUMS
  # wins. The release page's redirect and the Atom feed, unlike the API,
  # are not rate-limited for CI runners without a token.
  # REWRAP_UPGRADE_CANDIDATES (versions, newest first) replaces the lookup.
  candidates=${REWRAP_UPGRADE_CANDIDATES:-}
  if [ -z "$candidates" ]; then
    latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/miteshpant/rewrap/releases/latest || true)
    feed=$(curl -fsSL https://github.com/miteshpant/rewrap/releases.atom 2>/dev/null | grep -o 'releases/tag/v[0-9][0-9.]*' | sed 's#.*/v##' || true)
    candidates="${latest##*/tag/v} $feed"
  fi
  skipped=0
  for v in $candidates; do
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    # One release still uploading is release day; two in a row means the
    # archives are named differently now, and the test would quietly keep
    # testing an ever older release (review PF-8).
    [ "$skipped" -lt 2 ] || fail "the two newest releases have no $os/$arch archive: have the release file names changed? (tried: $candidates)"
    b=https://github.com/miteshpant/rewrap/releases/download/v$v
    if curl -fsSL -r 0-0 -o /dev/null "$b/rewrap_${v}_${os}_${arch}.tar.gz" 2>/dev/null && curl -fsSL -r 0-0 -o /dev/null "$b/SHA256SUMS" 2>/dev/null; then
      prev=$v; break
    fi
    echo "v$v has no published $os/$arch archive yet: trying an older release"
    skipped=$((skipped+1))
  done
  [ -n "$prev" ] || fail "no release with published files among: $candidates"
fi
tgz=rewrap_${prev}_${os}_${arch}.tar.gz
base=https://github.com/miteshpant/rewrap/releases/download/v$prev
curl -fsSL -o "$work/$tgz" "$base/$tgz"
curl -fsSL -o "$work/SHA256SUMS" "$base/SHA256SUMS"
(cd "$work" && grep " $tgz\$" SHA256SUMS | sha256sum -c - >/dev/null) || fail "the v$prev download does not match its SHA256SUMS"
tar xzf "$work/$tgz" -C "$work"
old="$work/rewrap_${prev}_${os}_${arch}/rewrap-server"
echo "upgrading from v$prev ($("$old" --version 2>/dev/null)) to $("$new" --version)"
export REWRAP_ADMIN_TOKEN=upgrade-$(openssl rand -hex 16)

start() { # start <binary> <port> <db> <key> <log>
  "$1" --addr "127.0.0.1:$2" --db "$3" --audit-key "$4" >>"$work/$5.log" 2>&1 &
  pids+=($!)
  for _ in $(seq 60); do curl -fs "127.0.0.1:$2/healthz" >/dev/null 2>&1 && return; sleep 0.2; done
  fail "server on $2 did not start"
}
stop() { kill "${pids[-1]}"; wait "${pids[-1]}" 2>/dev/null || true; unset 'pids[-1]'; }
api() { curl -fsS -X "$2" -H "Authorization: Bearer $REWRAP_ADMIN_TOKEN" -H 'Content-Type: application/json' ${4:+--data "$4"} "127.0.0.1:$1$3"; }
views=(/api/v1/agents /api/v1/jobs /api/v1/scans /api/v1/inventory /api/v1/audit /api/v1/setup /api/v1/policies /api/v1/ee/plan/config)

drill() { # drill <db> <label>
  local db=$1 key="$work/$2.key"
  openssl rand -hex 32 >"$key"; chmod 600 "$key"
  start "$old" 18601 "$db" "$key" "old-$2"
  local agent id token
  agent=$(api 18601 POST /api/v1/agents '{"name":"edge-1"}')
  id=$(echo "$agent" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  token=$(echo "$agent" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
  curl -fsS -X POST -H "Authorization: Bearer $token" --data '{"version":"old","hostname":"edge","sources":["/data"]}' 127.0.0.1:18601/api/v1/agent/heartbeat >/dev/null
  api 18601 POST /api/v1/jobs "{\"kind\":\"scan\",\"agent_id\":\"$id\",\"location\":\"/data\"}" >/dev/null
  for s in /srv/a /srv/b; do
    api 18601 POST /api/v1/scans/import "{\"tool\":\"rewrap\",\"source\":\"$s\",\"findings\":[{\"location\":\"$s/x.gpg\",\"format\":\"OpenPGP message\",\"risk\":\"critical\",\"quantum_vulnerable\":true,\"algorithms\":[{\"name\":\"RSA\",\"kind\":\"asymmetric\",\"quantum_vulnerable\":true,\"risk\":\"high\"}]}]}" >/dev/null
  done
  api 18601 PUT /api/v1/setup '{"org_name":"Upgrade Corp"}' >/dev/null
  api 18601 PUT /api/v1/ee/plan/config '{"systems":[{"id":"payroll","name":"Payroll","owner":"pat@example.com","patterns":["/srv/a/"]}]}' >/dev/null
  mkdir -p "$work/$2-before"
  for v in "${views[@]}"; do api 18601 GET "$v" >"$work/$2-before/$(echo "$v" | tr / _).json"; done
  stop

  start "$new" 18602 "$db" "$key" "new-$2"
  for v in "${views[@]}"; do
    api 18602 GET "$v" | python3 -c '
import json, sys
before = json.load(open(sys.argv[1]))
after = json.load(sys.stdin)
def keep(b, a, path="$"):
    """Everything before must still be there; new fields may appear."""
    if isinstance(b, dict):
        if not isinstance(a, dict):
            sys.exit(f"{path}: was an object")
        for k, v in b.items():
            if k in ("online", "last_seen"):
                continue  # depend on the clock
            if k == "description" and path.startswith("$.policies"):
                continue  # the prose of built-in policies ships with the binary, it is not stored data
            if k not in a:
                sys.exit(f"{path}.{k}: gone after the upgrade")
            keep(v, a[k], f"{path}.{k}")
    elif isinstance(b, list):
        if not isinstance(a, list) or len(a) < len(b):
            sys.exit(f"{path}: {len(b)} items before, {len(a) if isinstance(a, list) else 0} after")
        for i, (x, y) in enumerate(zip(b, a)):
            keep(x, y, f"{path}[{i}]")
    elif b != a:
        sys.exit(f"{path}: {b!r} before, {a!r} after")
keep(before, after)
' "$work/$2-before/$(echo "$v" | tr / _).json" || fail "$v changed across the upgrade ($2)"
  done
  grep -q '"valid":true' <<<"$(api 18602 GET /api/v1/audit/verify)" || fail "audit log invalid after the upgrade ($2)"
  api 18602 POST /api/v1/scans/import '{"tool":"rewrap","source":"/srv/c","findings":[]}' >/dev/null || fail "no writes after the upgrade ($2)"
  curl -fsS -X POST -H "Authorization: Bearer $token" --data '{"version":"new","hostname":"edge","sources":["/data"]}' 127.0.0.1:18602/api/v1/agent/heartbeat >/dev/null \
    || fail "an agent registered before the upgrade was refused ($2)"
  grep -q '"valid":true' <<<"$(api 18602 GET /api/v1/audit/verify)" || fail "audit log invalid after new writes ($2)"
  stop
  echo "upgrade from v$prev on $2: data served as before, audit log valid, writes accepted"
}

drill "$work/rewrap.db" sqlite
if [ -n "${REWRAP_TEST_POSTGRES:-}" ]; then
  name=rewrap_upgrade_$$
  psql "$REWRAP_TEST_POSTGRES" -qc "CREATE DATABASE $name"
  pg=$(python3 -c 'import sys, urllib.parse as u; p = u.urlparse(sys.argv[1]); print(u.urlunparse(p._replace(path="/" + sys.argv[2])))' "$REWRAP_TEST_POSTGRES" "$name")
  drill "$pg" postgres
  psql "$REWRAP_TEST_POSTGRES" -qc "DROP DATABASE IF EXISTS $name WITH (FORCE)" || true
fi
echo "upgrade test passed"
