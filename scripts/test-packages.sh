#!/usr/bin/env bash
# Installs the .deb and .rpm packages in clean Debian and Rocky Linux
# containers and checks that the agent, enrolled with `rewrap-agent enroll`,
# connects to a real server as the rewrap user and completes a scan job.
# Then removes the package and checks the administrator's config survives.
# Needs Docker and Go.
#   scripts/test-packages.sh dist        (after scripts/package-linux.sh)
set -euo pipefail
dist=$(cd "${1:?usage: test-packages.sh DIST}" && pwd)
src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
port=18089
admin=pkg-test-admin-token
ctr=""
cleanup() {
  [ -n "${srv:-}" ] && kill "$srv" 2>/dev/null
  [ -n "$ctr" ] && docker rm -f "$ctr" >/dev/null 2>&1
  rm -rf "$work"
}
trap cleanup EXIT

if command -v systemd-analyze >/dev/null; then
  # Unit file syntax and directives (the binary itself need not exist here).
  sed 's|/usr/bin/rewrap-agent|/bin/true|' "$src/packaging/linux/rewrap-agent.service" > "$work/rewrap-agent.service"
  systemd-analyze verify "$work/rewrap-agent.service"
  echo "systemd unit OK"
fi

(cd "$src" && go build -o "$work/rewrap-server" ./cmd/rewrap-server)
REWRAP_ADMIN_TOKEN=$admin "$work/rewrap-server" --addr "127.0.0.1:$port" --db "$work/server.db" >"$work/server.log" 2>&1 &
srv=$!
url="http://127.0.0.1:$port"
api() { curl -fsS -H "Authorization: Bearer $admin" -H 'Content-Type: application/json' "$@"; }
for _ in $(seq 1 50); do curl -fsS "$url/healthz" >/dev/null 2>&1 && break; sleep 0.2; done
field() { python3 -c "import json,sys; d=json.load(sys.stdin); $1"; }

check() { # name image install-command remove-command package
  local name=$1 image=$2 install=$3 remove=$4 pkg=$5 token id status
  echo "== $name ($image): $(basename "$pkg")"
  ctr=$(docker run -d --network host -v "$pkg:/pkg/$(basename "$pkg"):ro" "$image" sleep 600)
  inside() { docker exec -i "$ctr" sh -euc "$1"; }
  inside "$install /pkg/$(basename "$pkg") >/dev/null"
  inside "rewrap version && getent passwd rewrap >/dev/null && test -f /usr/lib/systemd/system/rewrap-agent.service && test -f /etc/rewrap/agent.json"
  inside "rewrap demo /tmp/demo >/dev/null && mkdir -p /srv/data && cp -r /tmp/demo/data/. /srv/data/ && chmod -R a+rX /srv/data"

  token=$(api -X POST "$url/api/v1/agents" -d "{\"name\":\"$name\"}" | field 'print(d["token"])')
  echo "$token" | inside "rewrap-agent enroll --server $url --source /srv/data >/dev/null"
  inside 'test "$(stat -c "%a %U %G" /etc/rewrap/agent-token)" = "640 root rewrap"'
  # As the service would run it: user rewrap, the packaged config.
  run() { inside "su -s /bin/sh rewrap -c 'rewrap-agent --config /etc/rewrap/agent.json --once'"; }
  run # first heartbeat: the server learns the agent's sources
  id=$(api "$url/api/v1/agents" | field "print([a['id'] for a in d if a['name']=='$name'][0])")
  api -X POST "$url/api/v1/jobs" -d "{\"kind\":\"scan\",\"agent_id\":\"$id\",\"location\":\"/srv/data\"}" >/dev/null
  run # claims and runs the scan
  status=$(api "$url/api/v1/jobs" | field "print([j['status'] for j in d if j['agent_id']=='$id'][0])")
  [ "$status" = done ] || { echo "scan job status: $status"; cat "$work/server.log"; exit 1; }
  echo "agent completed a scan job as user rewrap"

  # rpm keeps an edited config as agent.json.rpmsave
  inside "$remove >/dev/null 2>&1 && test ! -e /usr/bin/rewrap-agent && { test -f /etc/rewrap/agent.json || test -f /etc/rewrap/agent.json.rpmsave; }"
  echo "removed; administrator's config kept"
  docker rm -f "$ctr" >/dev/null; ctr=""
}
pick() { ls "$dist"/*"$1" | grep -E "$2" | head -1; }
check debian debian:12 "dpkg -i" "dpkg -r rewrap" "$(pick .deb amd64)"
check rocky rockylinux:9 "rpm -i" "rpm -e rewrap" "$(pick .rpm x86_64)"

# On a machine with systemd (the CI runner): install the .deb for real and
# run the agent as the systemd service.
if [ "${TEST_SYSTEMD:-}" = 1 ]; then
  echo "== systemd service on this machine"
  pkg=$(pick .deb amd64)
  sudo apt-get install -y -qq "$pkg" >/dev/null
  sudo mkdir -p /srv/rewrap-test && sudo rewrap demo /tmp/rewrap-demo >/dev/null
  sudo cp -r /tmp/rewrap-demo/data/. /srv/rewrap-test/ && sudo chmod -R a+rX /srv/rewrap-test
  token=$(api -X POST "$url/api/v1/agents" -d '{"name":"systemd"}' | field 'print(d["token"])')
  echo "$token" | sudo rewrap-agent enroll --server "$url" --source /srv/rewrap-test >/dev/null
  sudo systemctl enable --now rewrap-agent
  id=""
  for _ in $(seq 1 30); do
    id=$(api "$url/api/v1/agents" | field "print(next((a['id'] for a in d if a['name']=='systemd' and a['online']), ''))")
    [ -n "$id" ] && break; sleep 1
  done
  [ -n "$id" ] || { sudo systemctl status rewrap-agent --no-pager; sudo journalctl -u rewrap-agent --no-pager | tail -30; exit 1; }
  api -X POST "$url/api/v1/jobs" -d "{\"kind\":\"scan\",\"agent_id\":\"$id\",\"location\":\"/srv/rewrap-test\"}" >/dev/null
  status=""
  for _ in $(seq 1 60); do
    status=$(api "$url/api/v1/jobs" | field "print([j['status'] for j in d if j['agent_id']=='$id'][0])")
    [ "$status" = done ] && break; sleep 1
  done
  [ "$status" = done ] || { echo "scan job status: $status"; sudo journalctl -u rewrap-agent --no-pager | tail -30; exit 1; }
  [ "$(systemctl show -p User --value rewrap-agent)" = rewrap ]
  echo "systemd service completed a scan job as user rewrap"
  sudo apt-get purge -y -qq rewrap >/dev/null
  ! systemctl is-active --quiet rewrap-agent
  echo "purged; service stopped"
fi
echo "packages OK"
