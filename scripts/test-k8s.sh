#!/usr/bin/env bash
# End-to-end test of `rewrap k8s` on a real cluster (kind): seeds TLS and
# Opaque secrets, Ingresses with and without TLS, cert-manager Certificates
# and Istio PeerAuthentications (their CRDs only, no controllers), then scans
# twice: through kubectl's kubeconfig as the cluster admin, and with a token
# for the read-only service account in deploy/kubernetes/scanner-rbac.yaml,
# which proves those permissions are enough. Secret values must not appear
# in the results.
#
#   scripts/test-k8s.sh <rewrap binary>    (needs docker, kind, kubectl, openssl, python3)
set -euo pipefail
rewrap=$(realpath "$1")
src=$(cd "$(dirname "$0")/.." && pwd)
cluster=rewrap-k8s-test
work=$(mktemp -d)
trap 'kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

kind create cluster --name "$cluster" --wait 120s >/dev/null
k() { kubectl --context "kind-$cluster" "$@"; }

# CRDs for the cert-manager and Istio kinds the scanner reads.
cat > "$work/crds.yaml" <<'EOF'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: certificates.cert-manager.io}
spec:
  group: cert-manager.io
  names: {kind: Certificate, plural: certificates, singular: certificate}
  scope: Namespaced
  versions:
    - name: v1
      served: true
      storage: true
      schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: peerauthentications.security.istio.io}
spec:
  group: security.istio.io
  names: {kind: PeerAuthentication, plural: peerauthentications, singular: peerauthentication}
  scope: Namespaced
  versions:
    - name: v1
      served: true
      storage: true
      schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}
EOF
k apply -f "$work/crds.yaml" >/dev/null
k wait --for condition=established --timeout=60s crd/certificates.cert-manager.io crd/peerauthentications.security.istio.io >/dev/null

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/tls.key" -out "$work/tls.crt" -days 30 -subj /CN=shop.example.com 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$work/signing.pem"
k create namespace shop >/dev/null
k create namespace payments >/dev/null
k -n shop create secret tls shop-tls --cert "$work/tls.crt" --key "$work/tls.key" >/dev/null
k -n payments create secret generic api-signing --from-file=signing.pem="$work/signing.pem" --from-literal=password=not-a-key >/dev/null
cat > "$work/objects.yaml" <<'EOF'
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: shop, namespace: shop}
spec:
  tls: [{hosts: [shop.example.com], secretName: shop-tls}]
  rules: [{host: shop.example.com}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: legacy, namespace: shop}
spec:
  rules: [{host: old.example.com}]
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: shop, namespace: shop}
spec: {secretName: shop-tls, dnsNames: [shop.example.com], issuerRef: {kind: ClusterIssuer, name: letsencrypt}}
---
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: legacy, namespace: shop}
spec: {mtls: {mode: PERMISSIVE}}
EOF
k apply -f "$work/objects.yaml" >/dev/null

check() { # name, result file
  python3 - "$1" "$2" "$work" <<'EOF'
import json, sys
name, path, work = sys.argv[1:]
res = json.load(open(path))
def fail(msg):
    print(f"FAIL: {name}: {msg}"); sys.exit(1)
if res.get("errors"):
    fail(f"errors: {res['errors']}")
by = {f["location"].split("/", 3)[3]: f for f in res["findings"]}
want = {
    "shop/secret/shop-tls/tls.crt": "X.509 certificate",
    "shop/secret/shop-tls/tls.key": "Private key",
    "payments/secret/api-signing/signing.pem": "Private key",
    "shop/ingress/shop": "Kubernetes Ingress TLS",
    "shop/ingress/legacy": "Kubernetes Ingress without TLS",
    "shop/certificate/shop": "cert-manager Certificate",
    "shop/peerauthentication/legacy": "Istio mutual TLS policy",
}
for loc, fmt in want.items():
    f = by.get(loc)
    if not f or f["format"] != fmt:
        fail(f"{loc}: want {fmt}, got {f and f['format']}; found {sorted(by)}")
if not by["shop/ingress/shop"]["quantum_vulnerable"]:
    fail("ingress verdict")
if any("password" in l for l in by):
    fail("a non-crypto value was reported")
text = open(path).read()
for secret in ("not-a-key", "BEGIN", open(f"{work}/tls.key").read().splitlines()[1]):
    if secret in text:
        fail("a secret value is in the result")
if any("service-account-token" in json.dumps(f) for f in res["findings"]):
    fail("service account token secrets must be skipped")
print(f"ok: {name}: {len(res['findings'])} findings, every expected one present, no secret values")
EOF
}

# 1. As the admin, through kubectl's (YAML) kubeconfig and context.
"$rewrap" k8s --context "kind-$cluster" --format json -o "$work/admin.json"
check admin "$work/admin.json"

# 2. As the read-only service account, with a JSON kubeconfig and no kubectl.
k apply -f "$src/deploy/kubernetes/scanner-rbac.yaml" >/dev/null
token=$(k -n rewrap create token rewrap-scanner --duration 10m)
k config view --raw --minify --flatten -o json | python3 -c '
import json, sys
kc = json.load(sys.stdin); tok = sys.argv[1]
kc["users"] = [{"name": "scanner", "user": {"token": tok}}]
kc["contexts"][0]["context"]["user"] = "scanner"
json.dump(kc, sys.stdout)' "$token" > "$work/sa.json"
PATH=/usr/bin:/bin "$rewrap" k8s --kubeconfig "$work/sa.json" --format json -o "$work/sa-result.json"
check read-only-service-account "$work/sa-result.json"

# 3. A service account without the role is refused, and says so.
k -n rewrap create serviceaccount nobody >/dev/null
token=$(k -n rewrap create token nobody --duration 10m)
python3 -c '
import json, sys
kc = json.load(open(sys.argv[1])); kc["users"][0]["user"]["token"] = sys.argv[2]
json.dump(kc, open(sys.argv[1], "w"))' "$work/sa.json" "$token"
"$rewrap" k8s --kubeconfig "$work/sa.json" --format json -o "$work/denied.json" || true
python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
assert any("403" in e for e in r["errors"]), r["errors"]
print("ok: no role: refused with 403, reported per API")' "$work/denied.json"
