#!/usr/bin/env bash
# Round trip with CBOMkit's scanner: cbomkit-theia (the Post-Quantum
# Cryptography Alliance's CBOM generator) scans files made by openssl,
# Rewrap imports its CBOM, and every key and certificate it lists must be
# rated, none read as safe; Rewrap's own CBOM of the same files must name
# the same algorithms.
#   scripts/test-cbomkit.sh <rewrap binary>       (cbomkit-theia on PATH)
set -euo pipefail
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
command -v cbomkit-theia >/dev/null || { echo "install it: go install github.com/cbomkit/cbomkit-theia@v1.3.0"; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/files"
cd "$work/files"
openssl req -x509 -newkey rsa:2048 -nodes -keyout web.key -out web.crt -subj /CN=shop.example.com -days 30 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out signer.key
openssl genpkey -algorithm ed25519 -out deploy.key 2>/dev/null
cbomkit-theia dir . > "$work/theia.json" 2>/dev/null
"$bin" import-cbom --vendor cbomkit-theia "$work/theia.json" -o "$work/imported.json" >/dev/null 2>&1
"$bin" scan . --format cyclonedx -o "$work/rewrap.cdx.json" >/dev/null 2>&1 || true
python3 - "$work/theia.json" "$work/imported.json" "$work/rewrap.cdx.json" <<'PY'
import json, sys
theia = json.load(open(sys.argv[1]))
imported = json.load(open(sys.argv[2]))
ours = json.load(open(sys.argv[3]))
kinds = {c["name"]: c.get("cryptoProperties", {}).get("assetType") for c in theia["components"]}
print(f"cbomkit-theia listed {len(theia['components'])} assets: {sorted(set(kinds))}")
bad = [f["location"] for f in imported["findings"]
       if not f.get("quantum_vulnerable") and not any(a["name"].startswith(("SHA", "AES")) for a in f.get("algorithms") or [])]
if bad:
    sys.exit(f"FAIL: read as safe: {bad}")
mine = {c["name"] for c in ours["components"] if c.get("type") == "cryptographic-asset"}
for want in ("RSA-2048", "P-256", "Ed25519"):
    if not any(want.lower() in n.lower() for n in mine):
        sys.exit(f"FAIL: Rewrap's own CBOM lacks {want}: {sorted(mine)}")
print(f"imported {len(imported['findings'])} findings, {imported['summary']['quantum_vulnerable']} quantum-vulnerable; Rewrap's CBOM names {len(mine)} assets")
PY
echo "CBOMkit round trip passed"
