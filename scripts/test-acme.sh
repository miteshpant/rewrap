#!/usr/bin/env bash
# `rewrap cert renew` end to end against Pebble, Let's Encrypt's test CA:
# a site's RSA-2048 certificate is reissued as ECDSA P-384 over ACME with
# real HTTP-01 validation (Pebble resolves the names to 127.0.0.1 through
# pebble-challtestsrv and fetches the token from Rewrap's responder), the
# files are replaced with backups, and a rescan shows the new key.
#   scripts/test-acme.sh path/to/rewrap path/to/pebble-bin-folder
set -euo pipefail
rewrap=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
bin=$(cd "$2" && pwd)
work=$(mktemp -d)
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT
cd "$work"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout wfe.key -out wfe.pem \
  -subj /CN=localhost -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" -days 2 2>/dev/null
cat > pebble.json <<EOF
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000",
 "certificate":"$work/wfe.pem","privateKey":"$work/wfe.key","httpPort":5002,"tlsPort":5001,
 "ocspResponderURL":"","externalAccountBindingRequired":false}}
EOF
"$bin/pebble-challtestsrv" -dns01 127.0.0.1:8053 -http01 "" -https01 "" -tlsalpn01 "" -doh "" \
  -management 127.0.0.1:8055 -defaultIPv6 "" >cts.log 2>&1 &
pids+=($!)
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 "$bin/pebble" -config pebble.json -dnsserver 127.0.0.1:8053 >pebble.log 2>&1 &
pids+=($!)
for _ in $(seq 100); do curl -sfk https://127.0.0.1:14000/dir >/dev/null && break; sleep 0.1; done
curl -sfk https://127.0.0.1:14000/dir >/dev/null || { cat pebble.log; exit 1; }

openssl req -x509 -newkey rsa:2048 -nodes -keyout site.key -out site.crt -subj /CN=www.rewrap.test \
  -addext "subjectAltName=DNS:www.rewrap.test,DNS:shop.rewrap.test" -days 20 2>/dev/null
before=$("$rewrap" scan site.crt --format json)
echo "$before" | grep -q '"RSA-2048' || { echo "expected RSA-2048 before: $before"; exit 1; }

"$rewrap" cert renew --cert site.crt --key site.key --acme-directory https://127.0.0.1:14000/dir \
  --acme-ca wfe.pem --http-listen 127.0.0.1:5002 --key-type ecdsa-p384 --account-key acct.key | tee renew.txt
grep -q "RSA-2048, expiring .* -> ECDSA-P384" renew.txt
ls site.crt.bak-* site.key.bak-* >/dev/null
[ "$(stat -c %a site.key)" = 600 ]
openssl x509 -in site.crt -noout -text | grep -q "DNS:shop.rewrap.test"
openssl x509 -in site.crt -noout -text | grep -q "Pebble Intermediate"
# The new key matches the new certificate.
[ "$(openssl x509 -in site.crt -noout -pubkey | sha256sum)" = "$(openssl pkey -in site.key -pubout | sha256sum)" ]
# The leaf: the CA's own intermediate is RSA, so scan the site's certificate alone.
openssl x509 -in site.crt -out leaf.pem
after=$("$rewrap" scan leaf.pem --format json)
echo "$after" | grep -q '"ECDSA-P-384' || { echo "expected ECDSA P-384 after: $after"; exit 1; }
if echo "$after" | grep -q '"RSA-2048'; then echo "RSA-2048 still reported"; exit 1; fi

# A wrong ACME CA (no trust) fails without touching the files.
sum=$(sha256sum site.crt site.key)
if "$rewrap" cert renew --cert site.crt --key site.key --acme-directory https://127.0.0.1:14000/dir \
  --http-listen 127.0.0.1:5002 --account-key acct.key >/dev/null 2>&1; then
  echo "renewal against an untrusted ACME server succeeded"; exit 1
fi
[ "$sum" = "$(sha256sum site.crt site.key)" ]
echo "ACME renewal test passed"
