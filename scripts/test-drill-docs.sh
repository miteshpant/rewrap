#!/usr/bin/env bash
# Runs the "Your first drill" commands in docs/drill.md exactly as written,
# in a temporary home, and checks what the page says you should see.
#   scripts/test-drill-docs.sh <folder holding rewrap>
set -euo pipefail
dir=$(cd "$1" && pwd)
src=$(cd "$(dirname "$0")/.." && pwd)
export HOME=$(mktemp -d)
trap 'rm -rf "$HOME"' EXIT
export PATH="$dir:$PATH"
[ -x "$dir/rewrap" ] || { echo "FAIL: no rewrap in $dir"; exit 1; }
# The bash blocks between the quickstart markers, as one script.
awk '/<!-- quickstart -->/{on=1} /<!-- \/quickstart -->/{on=0} on' "$src/docs/drill.md" |
  awk '/^```bash$/{b=1; next} /^```$/{b=0; next} b' >"$HOME/quickstart.sh"
grep -q "rewrap drill" "$HOME/quickstart.sh" || { echo "FAIL: no quickstart in docs/drill.md"; exit 1; }
start=$(date +%s)
out=$(cd "$HOME" && bash -e "$HOME/quickstart.sh" 2>&1) || { echo "$out"; echo "FAIL: a quickstart command failed"; exit 1; }
took=$(( $(date +%s) - start ))
fail() { echo "FAIL: $*"; echo "$out" | tail -40; exit 1; }
for want in "Agility score:" "Critical path" "Finance backups" "Identity and tokens" "Edge certificates" \
  "US Executive Order 14412" "A certificate authority is compromised" "5 passed, 0 broke" "Originals: unchanged"; do
  grep -qF -- "$want" <<<"$out" || fail "the quickstart output lacks \"$want\""
done
grep -q "Crypto-agility drill" "$HOME/drill-demo/drill.html" || fail "no board report"
# The federal scenario covers only the high-value application.
fed=$(cd "$HOME/drill-demo" && rewrap drill --config plan.json --scenario federal-2030 --format json scan.json)
python3 -c 'import json,sys; r=json.load(sys.stdin); names={s["name"] for s in r["systems"]}; sys.exit(0 if names=={"Finance backups"} else 1)' <<<"$fed" ||
  fail "the federal scenario should cover Finance backups only"
echo "drill quickstart passed in ${took}s"
