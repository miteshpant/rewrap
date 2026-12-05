#!/usr/bin/env bash
# Tests the integrations in docs/integrations.md: the pre-commit hooks, the
# GitLab CI template's script and the Helm chart. (The CBOM is checked by
# scripts/validate-cbom.sh, install.sh by scripts/test-install.sh.)
#   scripts/test-integrations.sh       (needs Go, Python 3 and git)
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
go build -o "$work/bin/rewrap" "$src/cmd/rewrap"
export PATH="$work/bin:$PATH"

echo "== pre-commit hooks"
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q "pre-commit==4.7.0" "pyyaml==6.0.2"
repo="$work/repo"
git init -q "$repo"
gitc() { git -C "$repo" -c user.name=t -c user.email=t@example.com "$@"; }
printf 'package main\n\nfunc main() {}\n' > "$repo/main.go"
gitc add -A && gitc commit -qm clean
(cd "$repo" && "$work/venv/bin/pre-commit" try-repo "$src" --all-files) > "$work/pc.log" 2>&1 \
  || { cat "$work/pc.log"; fail "hooks fail on a clean repository"; }
openssl genrsa -out "$repo/server-key.pem" 2048 2>/dev/null
gitc add -A && gitc commit -qm key
if (cd "$repo" && "$work/venv/bin/pre-commit" try-repo "$src" rewrap-scan --all-files) > "$work/pc.log" 2>&1; then
  cat "$work/pc.log"; fail "rewrap-scan passed with an RSA private key in the repository"
fi
grep -q "server-key.pem" "$work/pc.log" || fail "rewrap-scan did not name the key"
git -C "$repo" rm -q server-key.pem
printf 'package main\n\nimport "crypto/tls"\n\nvar C = &tls.Config{InsecureSkipVerify: true}\n\nfunc main() {}\n' > "$repo/main.go"
gitc add -A && gitc commit -qm misuse
if (cd "$repo" && "$work/venv/bin/pre-commit" try-repo "$src" rewrap-misuse --all-files) > "$work/pc.log" 2>&1; then
  cat "$work/pc.log"; fail "rewrap-misuse passed with TLS verification disabled"
fi
echo "ok"

echo "== GitLab CI template"
# Run the job's scan script (the install lines need the network and are
# covered by test-install.sh) with each REWRAP_FAIL_ON setting.
"$work/venv/bin/python" - "$src/ci/gitlab/rewrap.gitlab-ci.yml" > "$work/gl.sh" <<'PY'
import sys, yaml
job = yaml.safe_load(open(sys.argv[1]))["rewrap-scan"]
assert job["image"].startswith("alpine:"), job["image"]
assert any("install.sh" in line for line in job["script"]), "job does not use install.sh"
print("set -e")
for k, v in job["variables"].items():
    print(f'{k}="${{{k}-{v}}}"')
print(job["script"][-1])
PY
rewrap demo "$work/demo" >/dev/null
gl() { (cd "$work/demo/data" && rm -f rewrap.* && sh "$work/gl.sh") > "$work/gl.log" 2>&1; }
if REWRAP_FAIL_ON=critical gl; then fail "template passed with critical findings"; fi
for f in rewrap.html rewrap.sarif rewrap.cdx.json rewrap.json; do
  [ -s "$work/demo/data/$f" ] || fail "template did not write $f"
done
REWRAP_FAIL_ON="" gl || { cat "$work/gl.log"; fail "template failed with REWRAP_FAIL_ON empty"; }
if REWRAP_PATH=/does-not-exist gl; then fail "template passed on a missing path"; fi
echo "ok"

echo "== Helm chart"
helm() { go run helm.sh/helm/v3/cmd/helm@v3.17.3 "$@"; }
chart="$src/deploy/helm/rewrap"
helm lint "$chart" >/dev/null
helm template t "$chart" > "$work/h.yaml"
helm template t "$chart" --set server.database.url=postgres://rewrap@db/rewrap --set server.replicas=3 \
  --set server.auditKey.secretName=ak --set server.database.passwordSecret.name=pg \
  --set server.tls.secretName=tls --set server.ingress.enabled=true --set agent.enabled=true \
  --set 'agent.config.sources={/data,s3://bucket/prefix}' --set agent.kmsConfigSecret=kms >> "$work/h.yaml"
"$work/venv/bin/python" - "$work/h.yaml" <<'PY'
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
kinds = sorted(d["kind"] for d in docs)
assert kinds.count("Deployment") == 3, kinds
for d in docs:
    if d["kind"] != "Deployment":
        continue
    pod = d["spec"]["template"]["spec"]
    assert pod["securityContext"]["runAsNonRoot"] is True
    for c in pod["containers"]:
        sc = c["securityContext"]
        assert sc["readOnlyRootFilesystem"] and not sc["allowPrivilegeEscalation"], c["name"]
cm = next(d for d in docs if d["kind"] == "ConfigMap")
cfg = json.loads(cm["data"]["agent.json"])
assert cfg["sources"] == ["/data", "s3://bucket/prefix"] and cfg["allow_migrate"] is False, cfg
PY
refuse() { # description, helm args...
  local what=$1; shift
  if helm template t "$chart" "$@" > /dev/null 2>&1; then fail "chart accepted $what"; fi
}
refuse "PostgreSQL without an audit key" --set server.database.url=postgres://rewrap@db/rewrap
refuse "two SQLite replicas" --set server.replicas=2
refuse "SQLite without persistence" --set server.persistence.enabled=false
refuse "an agent without sources" --set agent.enabled=true
echo "ok"
