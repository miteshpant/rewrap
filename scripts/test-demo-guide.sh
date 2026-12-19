#!/usr/bin/env bash
# Runs docs/demo-guide.md steps 2-10, 12 and 13 (everything that needs no
# internet, Docker or cluster) in a temporary home, so the guide's commands
# and the results it promises stay true release after release. Step 13 runs
# when the folder holding rewrap also holds rewrap-finder, rewrap-scanner
# and rewrap-remediator (make build).
#   scripts/test-demo-guide.sh <rewrap binary>
set -euo pipefail
rewrap=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
src=$(cd "$(dirname "$0")/.." && pwd)
export HOME=$(mktemp -d)
trap 'rm -rf "$HOME"' EXIT
bin="$HOME/bin"; mkdir -p "$bin"; ln -s "$rewrap" "$bin/rewrap"; export PATH="$bin:$PATH"
split=yes
for b in rewrap-finder rewrap-scanner rewrap-remediator; do
  if [ -x "$(dirname "$rewrap")/$b" ]; then ln -s "$(dirname "$rewrap")/$b" "$bin/$b"; else split=""; fi
done
fail() { echo "FAIL: $*"; exit 1; }
has() { grep -q -- "$2" <<<"$1" || fail "$3: expected \"$2\""; }

# 2. The demo folder. The guide downloads the example files for the
# installed version; here they come from this checkout.
mkdir -p ~/rewrap-demo && cd ~/rewrap-demo
rewrap demo . >/dev/null
ln -s "$src" kit

# 3-5. Find, report, fix.
out=$(rewrap scan data); has "$out" "OpenPGP message" "step 3"
before=$(sed -n 's/^Exposure score: \([0-9]*\).*/\1/p' <<<"$out")
rewrap scan data -o report.html >/dev/null; [ -s report.html ] || fail "step 4: no report"
rewrap scan data --format cyclonedx -o cbom.json >/dev/null; grep -q '"cryptographic-asset"' cbom.json || fail "step 4: CBOM has no cryptographic assets"
rewrap scan data --format cyclonedx-files -o bom-dependency-track.json >/dev/null; grep -q '"bomFormat": "CycloneDX"' bom-dependency-track.json || fail "step 4: no Dependency-Track BOM"
rewrap plan data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc >/dev/null
out=$(rewrap migrate data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes); has "$out" "5 done" "step 5"
after=$(rewrap scan data | sed -n 's/^Exposure score: \([0-9]*\).*/\1/p')
[ "$after" -gt "$before" ] || fail "step 5: score $before -> $after did not rise"

# 6. Code.
out=$(rewrap scan kit/pkg/misuse/testdata/corpus); has "$out" "RSA-1024" "step 6"
out=$(rewrap misuse kit/pkg/misuse/testdata/corpus || true); has "$out" "Crypto misuse (Python)" "step 6"; has "$out" "Crypto misuse (Java)" "step 6"

# 7. Network logs.
rewrap traffic kit/pkg/netscan/testdata/traffic -o traffic.html >/dev/null; grep -q "X25519MLKEM768" traffic.html || fail "step 7"

# 8. AD CS templates.
out=$(rewrap windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf); has "$out" "AD CS certificate template" "step 8"
grep -q '"enrollee_supplies_subject": "yes"' <<<"$(rewrap windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf --format json)" || fail "step 8: ESC1 not flagged"

# 9. ZIP.
mkdir -p zipdemo
printf 'salary,name\n120000,alice\n' > payroll.csv
zip -q -P demo-pass zipdemo/payroll-2019.zip payroll.csv
printf 'demo-pass\n' > zip-password.txt
has "$(rewrap scan zipdemo)" "ZipCrypto" "step 9 before"
rewrap migrate zipdemo --policy zip-aes256 --zip-password-file zip-password.txt --yes >/dev/null
has "$(rewrap scan zipdemo)" "WinZip AES-256" "step 9 after"

# 10. S/MIME.
mkdir -p maildemo
openssl req -x509 -newkey rsa:2048 -nodes -keyout old-mail.key -out old-mail.crt -subj /CN=finance -days 30 2>/dev/null
printf 'Board minutes: acquisition approved.\n' > minutes.txt
openssl smime -encrypt -aes256 -in minutes.txt -out maildemo/minutes.eml old-mail.crt
has "$(rewrap scan maildemo)" "RSA" "step 10 before"
rewrap cms keygen -o pq-mail >/dev/null
rewrap migrate maildemo --policy cms-pq --cms-key old-mail.key --cms-key pq-mail.key --cms-recipient pq-mail.pub --yes >/dev/null
has "$(rewrap scan maildemo)" "ML-KEM-768" "step 10 after"

# 12. Signatures.
rewrap keygen --scheme Ed25519MLDSA65 --label demo >/dev/null
rewrap sign data/docs/README.txt >/dev/null
has "$(rewrap verify --require-pq data/docs/README.txt.rws data/docs/README.txt)" "post-quantum" "step 12"

# 13. Three binaries.
if [ -n "$split" ]; then
  mkdir -p split && (cd split && rewrap demo . >/dev/null)
  has "$(rewrap-finder discover --path split/data -o sources.json 2>&1)" "Found 1 source: path 1" "step 13 discover"
  out=$(rewrap-scanner scan --sources sources.json); has "$out" "OpenPGP message" "step 13 scan"
  b13=$(sed -n 's/^Exposure score: \([0-9]*\).*/\1/p' <<<"$out")
  has "$(rewrap-scanner migrate split/data 2>&1 || true)" 'unknown command "migrate"' "step 13 boundary"
  rewrap-remediator plan split/data --keyring split/keys/keyring.json --pgp-key split/keys/pgp-private.asc >/dev/null
  has "$(rewrap-remediator migrate split/data --keyring split/keys/keyring.json --pgp-key split/keys/pgp-private.asc --yes)" "5 done" "step 13 migrate"
  a13=$(rewrap-scanner scan --sources sources.json | sed -n 's/^Exposure score: \([0-9]*\).*/\1/p')
  [ "$a13" -gt "$b13" ] || fail "step 13: score $b13 -> $a13 did not rise"
  printf 'Application,Owner,Host name\nCustomer portal,Ana Ruiz,fw.example.com\nLegacy site,Tom Becker,old.example.com\nHR,Priya Shah,hr.example.com\n' > cmdb.csv
  rewrap-finder discover --traffic kit/pkg/netscan/testdata/traffic --cmdb cmdb.csv -o found.json 2>/dev/null
  out=$(rewrap-finder reconcile --cmdb cmdb.csv found.json); has "$out" "coverage 67%" "step 13 reconcile"; has "$out" "host:hr.example.com" "step 13 reconcile"
else
  echo "step 13 skipped: build rewrap-finder, rewrap-scanner and rewrap-remediator next to rewrap (make build)"
fi

# The guide's commands, as written, are the ones run here.
for c in "rewrap demo ." "rewrap scan data -o report.html" "rewrap-finder discover --path split/data -o sources.json" \
         "rewrap-scanner scan --sources sources.json" "rewrap-remediator migrate split/data --keyring split/keys/keyring.json --pgp-key split/keys/pgp-private.asc --yes" \
         "rewrap-finder reconcile --cmdb cmdb.csv found.json" "rewrap migrate zipdemo --policy zip-aes256 --zip-password-file zip-password.txt --yes" \
         "rewrap migrate maildemo --policy cms-pq --cms-key old-mail.key --cms-key pq-mail.key --cms-recipient pq-mail.pub --yes" \
         "rewrap windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf" "rewrap traffic kit/pkg/netscan/testdata/traffic -o traffic.html"; do
  grep -qF -- "$c" "$src/docs/demo-guide.md" || fail "docs/demo-guide.md no longer shows: $c"
done
echo "demo guide test passed (score $before -> $after)"
