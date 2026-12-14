#!/usr/bin/env bash
# Uploads Rewrap's CBOM to a running Dependency-Track and checks the
# cryptographic assets arrive, as a team's CI would.
#   scripts/test-dependency-track.sh <rewrap binary>
set -euo pipefail
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
image=${DT_IMAGE:-dependencytrack/apiserver:4.13.6}
work=$(mktemp -d)
name=rewrap-dt-$$
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; docker logs --tail 40 "$name" 2>&1 || true; exit 1; }

docker run -d --name "$name" -p 18081:8080 -e ALPINE_METRICS_ENABLED=false "$image" >/dev/null
echo "waiting for Dependency-Track to start (it takes a minute or two)..."
for _ in $(seq 120); do
  curl -fs 127.0.0.1:18081/api/version >/dev/null 2>&1 && break
  sleep 3
done
curl -fs 127.0.0.1:18081/api/version >/dev/null || fail "Dependency-Track did not start"
api=http://127.0.0.1:18081/api

# The first sign-in must change the default password.
pass=Rewrap-$(openssl rand -hex 8)
curl -fsS -X POST "$api/v1/user/forceChangePassword" --data-urlencode username=admin --data-urlencode password=admin \
  --data-urlencode "newPassword=$pass" --data-urlencode "confirmPassword=$pass" >/dev/null || fail "password change"
jwt=$(curl -fsS -X POST "$api/v1/user/login" --data-urlencode username=admin --data-urlencode "password=$pass")
[ -n "$jwt" ] || fail "sign-in"

# The BOM, as docs/integrations.md shows: cyclonedx-files, because
# Dependency-Track 4 rejects a whole BOM holding cryptographic assets.
"$bin" demo "$work/data" >/dev/null
"$bin" scan "$work/data" --format cyclonedx-files -o "$work/rewrap.cdx.json" >/dev/null 2>&1 || true
[ -s "$work/rewrap.cdx.json" ] || fail "no BOM"
curl -fsS -X POST "$api/v1/bom" -H "Authorization: Bearer $jwt" \
  -F autoCreate=true -F projectName=rewrap-ci -F projectVersion=1 -F "bom=@$work/rewrap.cdx.json" >"$work/upload.json" || fail "upload"
token=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$work/upload.json")
for _ in $(seq 60); do
  busy=$(curl -fsS -H "Authorization: Bearer $jwt" "$api/v1/bom/token/$token" | python3 -c 'import json,sys; print(json.load(sys.stdin)["processing"])')
  [ "$busy" = False ] && break
  sleep 2
done
uuid=$(curl -fsS -H "Authorization: Bearer $jwt" "$api/v1/project/lookup?name=rewrap-ci&version=1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["uuid"])')
curl -fsS -H "Authorization: Bearer $jwt" "$api/v1/component/project/$uuid?pageSize=500" >"$work/components.json"
python3 - "$work/rewrap.cdx.json" "$work/components.json" <<'PY'
import json, sys
bom = json.load(open(sys.argv[1]))
got = json.load(open(sys.argv[2]))
want = {c["name"] for c in bom["components"]}
names = {c["name"] for c in got}
print(f"BOM: {len(want)} files with cryptography; Dependency-Track holds {len(got)} components")
if not want or want - names:
    sys.exit(f"FAIL: files missing in Dependency-Track: {sorted(want - names)[:5]}")
PY
# Each file's cryptography is in its properties.
cuuid=$(python3 -c 'import json,sys; print(next(c["uuid"] for c in json.load(open(sys.argv[1])) if c["name"].endswith(".gpg")))' "$work/components.json")
curl -fsS -H "Authorization: Bearer $jwt" "$api/v1/component/$cuuid/property" >"$work/props.json"
python3 - "$work/props.json" <<'PY'
import json, sys
# Dependency-Track keeps "rewrap:risk" as group "rewrap", name "risk".
props = {(p.get("groupName") or "") + ":" + p.get("propertyName", ""): p.get("propertyValue") for p in json.load(open(sys.argv[1]))}
print("properties of an OpenPGP file:", {k: v for k, v in props.items() if k in ("rewrap:risk", "rewrap:quantumVulnerable", "rewrap:algorithms")})
if props.get("rewrap:quantumVulnerable") != "true" or props.get("rewrap:risk") != "critical" or not props.get("rewrap:algorithms"):
    sys.exit(f"FAIL: properties missing: {props}")
PY
echo "Dependency-Track test passed"
