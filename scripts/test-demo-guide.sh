#!/usr/bin/env bash
# Runs docs/demo-guide.md steps 2-9 and 11-16 (everything that needs no
# internet, Docker or cluster) in a temporary home, with rewrap-finder,
# rewrap-scanner and rewrap-remediator as the guide installs them, so its
# commands and the results it promises stay true release after release.
#   scripts/test-demo-guide.sh <dir holding the three binaries>   (make build: bin)
# For compatibility the argument may also be a binary in that folder.
set -euo pipefail
dir=$1; [ -d "$dir" ] || dir=$(dirname "$dir")
dir=$(cd "$dir" && pwd)
src=$(cd "$(dirname "$0")/.." && pwd)
export HOME=$(mktemp -d)
trap 'rm -rf "$HOME"' EXIT
bin="$HOME/bin"; mkdir -p "$bin"; export PATH="$bin:$PATH"
for b in rewrap-finder rewrap-scanner rewrap-remediator; do
  [ -x "$dir/$b" ] || { echo "FAIL: no $b in $dir (make build)"; exit 1; }
  ln -s "$dir/$b" "$bin/$b"
done
fail() { echo "FAIL: $*"; exit 1; }
has() { grep -q -- "$2" <<<"$1" || fail "$3: expected \"$2\""; }
score() { sed -n 's/^Exposure score: \([0-9]*\).*/\1/p'; }

# 1. Check the install.
for b in rewrap-finder rewrap-scanner rewrap-remediator; do has "$($b version | head -1)" "^rewrap " "step 1 $b"; done

# 2. The demo folder. The guide downloads the example files for the
# installed version; here they come from this checkout.
mkdir -p ~/rewrap-demo && cd ~/rewrap-demo
rewrap-remediator demo . >/dev/null
ln -s "$src" kit

# 3-4. The finder.
has "$(rewrap-finder discover --path data -o sources.json 2>&1)" "Found 1 source: path 1" "step 3"
printf 'Application,Owner,Host name\nCustomer portal,Ana Ruiz,fw.example.com\nLegacy site,Tom Becker,old.example.com\nHR,Priya Shah,hr.example.com\n' > cmdb.csv
rewrap-finder discover --traffic kit/pkg/netscan/testdata/traffic --cmdb cmdb.csv -o found.json 2>/dev/null
out=$(rewrap-finder reconcile --cmdb cmdb.csv found.json); has "$out" "coverage 67%" "step 4"; has "$out" "host:hr.example.com" "step 4"

# 5-11. The scanner.
out=$(rewrap-scanner scan --sources sources.json); has "$out" "OpenPGP message" "step 5"
before=$(score <<<"$out")
rewrap-scanner scan data -o report.html >/dev/null; [ -s report.html ] || fail "step 6: no report"
rewrap-scanner scan data --format cyclonedx -o cbom.json >/dev/null; grep -q '"cryptographic-asset"' cbom.json || fail "step 6: CBOM has no cryptographic assets"
rewrap-scanner scan data --format cyclonedx-files -o bom-dependency-track.json >/dev/null; grep -q '"bomFormat": "CycloneDX"' bom-dependency-track.json || fail "step 6: no Dependency-Track BOM"
rewrap-scanner scan data --format json -o scan.json >/dev/null || true
drill=$(rewrap-scanner drill scan.json)
has "$drill" "Agility score:" "step 6 drill"
has "$drill" "re-encrypt stored data" "step 6 drill"
has "$(rewrap-scanner drill --list)" "ca-compromise" "step 6 drill --list"
out=$(rewrap-scanner scan kit/pkg/misuse/testdata/corpus); has "$out" "RSA-1024" "step 7"
out=$(rewrap-scanner misuse kit/pkg/misuse/testdata/corpus || true); has "$out" "Crypto misuse (Python)" "step 7"; has "$out" "Crypto misuse (Java)" "step 7"
rewrap-scanner traffic kit/pkg/netscan/testdata/traffic -o traffic.html >/dev/null; grep -q "X25519MLKEM768" traffic.html || fail "step 8"
out=$(rewrap-scanner windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf); has "$out" "AD CS certificate template" "step 9"
grep -q '"enrollee_supplies_subject": "yes"' <<<"$(rewrap-scanner windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf --format json)" || fail "step 9: ESC1 not flagged"
has "$(rewrap-scanner migrate data 2>&1 || true)" 'rewrap-scanner: unknown command "migrate"' "step 11"

# 12-16. The remediator.
reh=$(rewrap-remediator rehearsal --staging data/ --keyring keys/keyring.json --pgp-key keys/pgp-private.asc scan.json)
has "$reh" "5 passed, 0 broke" "step 12 rehearsal"
has "$reh" "Originals: unchanged" "step 12 rehearsal"
rewrap-remediator plan data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc >/dev/null
has "$(rewrap-remediator migrate data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes)" "5 done" "step 12"
after=$(rewrap-scanner scan --sources sources.json | score)
[ "$after" -gt "$before" ] || fail "step 12: score $before -> $after did not rise"

mkdir -p zipdemo
printf 'salary,name\n120000,alice\n' > payroll.csv
zip -q -P demo-pass zipdemo/payroll-2019.zip payroll.csv
printf 'demo-pass\n' > zip-password.txt
has "$(rewrap-scanner scan zipdemo)" "ZipCrypto" "step 13 before"
rewrap-remediator migrate zipdemo --policy zip-aes256 --zip-password-file zip-password.txt --yes >/dev/null
has "$(rewrap-scanner scan zipdemo)" "WinZip AES-256" "step 13 after"

mkdir -p maildemo
openssl req -x509 -newkey rsa:2048 -nodes -keyout old-mail.key -out old-mail.crt -subj /CN=finance -days 30 2>/dev/null
printf 'Board minutes: acquisition approved.\n' > minutes.txt
openssl smime -encrypt -aes256 -in minutes.txt -out maildemo/minutes.eml old-mail.crt
has "$(rewrap-scanner scan maildemo)" "RSA" "step 14 before"
rewrap-remediator cms keygen -o pq-mail >/dev/null
rewrap-remediator migrate maildemo --policy cms-pq --cms-key old-mail.key --cms-key pq-mail.key --cms-recipient pq-mail.pub --yes >/dev/null
has "$(rewrap-scanner scan maildemo)" "ML-KEM-768" "step 14 after"

has "$(rewrap-scanner scan services)" "Exposure score: 33/100" "step 15 before"
has "$(rewrap-remediator fix services)" "5 fixed, 0 need a person" "step 15 preview"
has "$(rewrap-remediator fix services --write)" "5 file(s) written" "step 15 write"
has "$(rewrap-scanner scan services)" "Exposure score: 100/100" "step 15 after"
has "$(rewrap-remediator remediate nginx)" "X25519MLKEM768" "step 15"

rewrap-remediator keygen --scheme Ed25519MLDSA65 --label demo >/dev/null
rewrap-remediator sign data/docs/README.txt >/dev/null
has "$(rewrap-scanner verify --require-pq data/docs/README.txt.rws data/docs/README.txt)" "post-quantum" "step 16"

# The guide's commands, as written, are the ones run here.
while IFS= read -r c; do
  grep -qF -- "$c" "$src/docs/demo-guide.md" || fail "docs/demo-guide.md no longer shows: $c"
done <<'LIST'
rewrap-remediator demo .
rewrap-finder discover --path data -o sources.json
rewrap-finder discover --traffic kit/pkg/netscan/testdata/traffic --cmdb cmdb.csv -o found.json
rewrap-finder reconcile --cmdb cmdb.csv found.json
rewrap-scanner scan --sources sources.json
rewrap-scanner scan data -o report.html
rewrap-scanner scan data --format cyclonedx -o cbom.json
rewrap-scanner scan data --format json -o scan.json
rewrap-scanner drill scan.json
rewrap-scanner misuse kit/pkg/misuse/testdata/corpus
rewrap-scanner traffic kit/pkg/netscan/testdata/traffic -o traffic.html
rewrap-scanner windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf
rewrap-scanner migrate data
rewrap-remediator rehearsal --staging data/ --keyring keys/keyring.json --pgp-key keys/pgp-private.asc scan.json
rewrap-remediator plan data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc
rewrap-remediator migrate data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes
rewrap-remediator migrate zipdemo --policy zip-aes256 --zip-password-file zip-password.txt --yes
rewrap-remediator migrate maildemo --policy cms-pq --cms-key old-mail.key --cms-key pq-mail.key --cms-recipient pq-mail.pub --yes
rewrap-scanner scan services
rewrap-remediator fix services
rewrap-remediator fix services --write
rewrap-remediator remediate nginx
rewrap-remediator sign data/docs/README.txt
rewrap-scanner verify --require-pq data/docs/README.txt.rws data/docs/README.txt
LIST
echo "demo guide test passed (score $before -> $after)"
