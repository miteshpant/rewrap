#!/usr/bin/env bash
# Builds this commit for the Mac it runs on, installs it with the Homebrew
# formulas that releases publish (from a local tap, with file:// URLs):
# first rewrap-scanner alone, then rewrap, which carries all three binaries.
# Then it
# enrolls the agent, starts it with `brew services` and checks that it
# completes a scan job against a real server. Cleans up afterwards.
# Runs on macOS with Homebrew and Go (the CI macOS runner).
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
version=v0.0.1
v=${version#v}
port=18090
admin=brew-test-admin-token
tap=local/rewrap-test
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1
cleanup() {
  brew services stop rewrap >/dev/null 2>&1 || true
  brew uninstall --force rewrap rewrap-finder rewrap-scanner rewrap-remediator rewrap-agentwatch >/dev/null 2>&1 || true
  brew untap "$tap" >/dev/null 2>&1 || true
  [ -n "${srv:-}" ] && kill "$srv" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

case "$(uname -m)" in arm64) arch=arm64 ;; *) arch=amd64 ;; esac
cd "$src"
for f in rewrap rewrap-finder rewrap-scanner rewrap-remediator rewrap-agentwatch; do
  name="${f}_${v}_darwin_${arch}"
  mkdir -p "$work/dist/$name"
  case "$f" in
    rewrap)
      for cmd in rewrap rewrap-server rewrap-agent; do
        CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/miteshpant/rewrap.Version=$version" -o "$work/dist/$name/$cmd" "./cmd/$cmd"
      done ;;
    *)
      CGO_ENABLED=0 go build -trimpath -tags "rewrap_${f#rewrap-}" -ldflags "-X github.com/miteshpant/rewrap.Version=$version" -o "$work/dist/$name/$f" ./cmd/rewrap ;;
  esac
  tar -C "$work/dist" -czf "$work/dist/$name.tar.gz" "$name"
  (cd "$work/dist" && shasum -a 256 "$name.tar.gz") >> "$work/SHA256SUMS"
  # The formula lists every platform; only this Mac's archive is used.
  for t in darwin_arm64 darwin_amd64 linux_arm64 linux_amd64; do
    [ "$t" = "darwin_$arch" ] || printf '%064d  %s_%s_%s.tar.gz\n' 0 "$f" "$v" "$t" >> "$work/SHA256SUMS"
  done
done

brew tap-new --no-git "$tap" >/dev/null
formula_dir="$(brew --repository)/Library/Taps/${tap%/*}/homebrew-${tap#*/}/Formula"
for f in rewrap rewrap-finder rewrap-scanner rewrap-remediator rewrap-agentwatch; do
  scripts/homebrew-formula.sh "$version" "$work/SHA256SUMS" "$f" |
    sed "s|https://github.com/miteshpant/rewrap/releases/download/$version/|file://$work/dist/|" > "$formula_dir/$f.rb"
done

# One binary on its own: the scanner, and nothing else.
brew install "$tap/rewrap-scanner"
grep -q "rewrap $version" <<<"$(rewrap-scanner version)"
! command -v rewrap-remediator >/dev/null || { echo "rewrap-scanner also installed rewrap-remediator"; exit 1; }
! command -v rewrap >/dev/null || { echo "rewrap-scanner also installed rewrap"; exit 1; }
echo "rewrap-scanner formula installed alone"

# Everything: rewrap carries the other four, and conflicts with them.
brew uninstall rewrap-scanner >/dev/null
brew install "$tap/rewrap"
for b in rewrap rewrap-finder rewrap-scanner rewrap-remediator rewrap-agentwatch; do
  grep -q "rewrap $version" <<<"$("$b" version)" || { echo "$b: wrong version"; exit 1; }
done
echo "rewrap formula installed all five"

go build -o "$work/rewrap-server" ./cmd/rewrap-server
REWRAP_ADMIN_TOKEN=$admin "$work/rewrap-server" --addr "127.0.0.1:$port" --db "$work/server.db" >"$work/server.log" 2>&1 &
srv=$!
url="http://127.0.0.1:$port"
api() { curl -fsS -H "Authorization: Bearer $admin" -H 'Content-Type: application/json' "$@"; }
field() { python3 -c "import json,sys; d=json.load(sys.stdin); $1"; }
for _ in $(seq 1 50); do curl -fsS "$url/healthz" >/dev/null 2>&1 && break; sleep 0.2; done

rewrap demo "$work/demo" >/dev/null
token=$(api -X POST "$url/api/v1/agents" -d '{"name":"brew"}' | field 'print(d["token"])')
echo "$token" | rewrap-agent enroll --config "$(brew --prefix)/etc/rewrap/agent.json" --server "$url" --source "$work/demo/data" >/dev/null
brew services start rewrap
id=""
for _ in $(seq 1 60); do
  id=$(api "$url/api/v1/agents" | field "print(next((a['id'] for a in d if a['name']=='brew' and a['online']), ''))")
  [ -n "$id" ] && break; sleep 1
done
[ -n "$id" ] || { brew services info rewrap; tail -30 "$(brew --prefix)/var/log/rewrap-agent.log" || true; exit 1; }
api -X POST "$url/api/v1/jobs" -d "{\"kind\":\"scan\",\"agent_id\":\"$id\",\"location\":\"$work/demo/data\"}" >/dev/null
status=""
for _ in $(seq 1 60); do
  status=$(api "$url/api/v1/jobs" | field "print([j['status'] for j in d if j['agent_id']=='$id'][0])")
  [ "$status" = done ] && break; sleep 1
done
[ "$status" = done ] || { echo "scan job status: $status"; tail -30 "$(brew --prefix)/var/log/rewrap-agent.log" || true; exit 1; }
echo "brew services agent completed a scan job"
