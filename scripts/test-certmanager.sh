#!/usr/bin/env bash
# `rewrap cert k8s-renew` end to end on a real cluster (kind) with a real
# cert-manager: a Certificate issued with RSA-2048 is reissued as ECDSA
# P-384 by a service account that may only patch Certificates and read the
# Secret, and the Secret then holds a P-384 certificate. A service account
# without those permissions is refused.
#
#   scripts/test-certmanager.sh <rewrap binary>   (needs docker, kind, kubectl, openssl, python3)
set -euo pipefail
rewrap=$(realpath "$1")
version=${CERT_MANAGER_VERSION:-v1.21.3}
cluster=rewrap-cm-test
work=$(mktemp -d)
trap 'kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

kind create cluster --name "$cluster" --wait 120s >/dev/null
k() { kubectl --context "kind-$cluster" "$@"; }

k apply -f "https://github.com/cert-manager/cert-manager/releases/download/$version/cert-manager.yaml" >/dev/null
k -n cert-manager wait --for=condition=Available deployment --all --timeout=240s >/dev/null

k create namespace shop >/dev/null
cat > "$work/cert.yaml" <<'EOF'
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: selfsigned, namespace: shop}
spec: {selfSigned: {}}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: shop-tls, namespace: shop}
spec:
  secretName: shop-tls
  dnsNames: [shop.example.com]
  issuerRef: {name: selfsigned, kind: Issuer}
  privateKey: {algorithm: RSA, size: 2048}
EOF
# The webhook can take a moment after it reports Available.
for i in $(seq 30); do k apply -f "$work/cert.yaml" >/dev/null 2>&1 && break; sleep 4; done
k apply -f "$work/cert.yaml" >/dev/null
k -n shop wait certificate/shop-tls --for=condition=Ready --timeout=120s >/dev/null
keyinfo() { k -n shop get secret shop-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -text | grep -E "Public-Key|NIST CURVE"; }
grep -q "2048 bit" <<<"$(keyinfo)" || fail "expected RSA-2048 before: $(keyinfo)"
echo "ok: issued with RSA-2048"

# The least a renewer needs.
cat > "$work/rbac.yaml" <<'EOF'
apiVersion: v1
kind: ServiceAccount
metadata: {name: rewrap-renewer, namespace: shop}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: rewrap-renewer, namespace: shop}
rules:
  - apiGroups: [cert-manager.io]
    resources: [certificates]
    verbs: [get, patch]
  - apiGroups: [cert-manager.io]
    resources: [certificates/status]
    verbs: [patch]
  - apiGroups: [""]
    resources: [secrets]
    resourceNames: [shop-tls]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: rewrap-renewer, namespace: shop}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: rewrap-renewer}
subjects: [{kind: ServiceAccount, name: rewrap-renewer, namespace: shop}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nobody, namespace: shop}
EOF
k apply -f "$work/rbac.yaml" >/dev/null
kubeconfig_for() {
  token=$(k -n shop create token "$1" --duration 10m)
  k config view --raw --minify --flatten -o json | python3 -c '
import json, sys
kc = json.load(sys.stdin)
kc["users"] = [{"name": "sa", "user": {"token": sys.argv[1]}}]
kc["contexts"][0]["context"]["user"] = "sa"
json.dump(kc, sys.stdout)' "$token" > "$work/$1.json"
}

kubeconfig_for nobody
if "$rewrap" cert k8s-renew --kubeconfig "$work/nobody.json" --namespace shop --name shop-tls --algorithm ECDSA --size 384 --wait 20s >"$work/denied.txt" 2>&1; then
  fail "a service account without permissions reissued the certificate"
fi
grep -q "403" "$work/denied.txt" || fail "expected a 403: $(cat "$work/denied.txt")"
echo "ok: no permissions: refused"

kubeconfig_for rewrap-renewer
PATH=/usr/bin:/bin "$rewrap" cert k8s-renew --kubeconfig "$work/rewrap-renewer.json" --namespace shop --name shop-tls \
  --algorithm ECDSA --size 384 --wait 120s | tee "$work/renew.txt"
grep -q "from RSA-2048 to ECDSA-P384" "$work/renew.txt" || fail "unexpected output"
grep -q "384 bit" <<<"$(keyinfo)" || fail "expected P-384 after: $(keyinfo)"
[ "$(k -n shop get certificate shop-tls -o jsonpath='{.spec.privateKey.rotationPolicy}')" = Always ] || fail "rotationPolicy not Always"
k -n shop wait certificate/shop-tls --for=condition=Ready --timeout=60s >/dev/null
echo "ok: reissued as ECDSA P-384 by the least-privileged service account"

# Scanning the cluster shows the new key.
"$rewrap" k8s --context "kind-$cluster" --namespace shop --format json -o "$work/scan.json" || true
python3 - "$work/scan.json" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
names = [a["name"] for f in r["findings"] for a in f.get("algorithms") or [] if "secret/shop-tls" in f["location"]]
assert any("ECDSA" in n for n in names), names
assert not any(n.startswith("RSA") for n in names), names
print("ok: rescan shows", sorted(set(names)))
EOF
echo "cert-manager renewal test passed"
