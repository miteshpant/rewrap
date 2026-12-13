#!/usr/bin/env bash
# Runs Rewrap and other open-source tools on the same labelled corpus and
# scores them (scripts/bench/compare.py). Tools that are not installed are
# left out of the table.
#
#   scripts/bench/compare.sh [--update]          (--update rewrites docs/benchmark-comparison.md)
#
# Tools looked for on PATH: gitleaks, cbomkit-theia, semgrep (with the
# semgrep-rules checkout in $SEMGREP_RULES). The corpus is Rewrap's
# benchmark corpus (go test ./internal/scanbench -corpus) plus samples made
# by openssl, ssh-keygen, keytool, gpg, age and zip (tool-corpus.sh).
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
corpus="$work/corpus"
mkdir -p "$corpus"
cd "$src"
go build -o "$work/rewrap" ./cmd/rewrap
go test -count=1 ./internal/scanbench -run TestDetectionBenchmark -corpus "$corpus" >/dev/null
scripts/bench/tool-corpus.sh "$corpus"

versions="{\"Rewrap\": \"$("$work/rewrap" version | head -1 | awk '{print $2}') ($(git rev-parse --short HEAD))\""
args=(--rewrap "$work/rewrap.json")
"$work/rewrap" scan "$corpus" --format json -o "$work/rewrap.json" || true

if command -v gitleaks >/dev/null; then
  gitleaks dir "$corpus" --report-format json --report-path "$work/gitleaks.json" --no-banner --exit-code 0 >/dev/null 2>&1
  versions="$versions, \"gitleaks\": \"${GITLEAKS_VERSION:-$(gitleaks version | head -1)}\""
  args+=(--gitleaks "$work/gitleaks.json")
fi
if command -v cbomkit-theia >/dev/null; then
  (cd "$corpus" && cbomkit-theia dir . > "$work/theia.json" 2>/dev/null)
  versions="$versions, \"cbomkit-theia\": \"${THEIA_VERSION:-installed}\""
  args+=(--theia "$work/theia.json")
fi
if command -v semgrep >/dev/null && [ -n "${SEMGREP_RULES:-}" ]; then
  rules="$work/semgrep-rules"
  for d in go/lang/security/audit/crypto java/lang/security/audit/crypto python/cryptography python/pycryptodome \
           javascript/node-crypto csharp/lang/security/cryptography swift/lang/crypto; do
    mkdir -p "$rules/$d"
    find "$SEMGREP_RULES/$d" -name '*.yaml' -exec cp {} "$rules/$d/" \;
  done
  (cd "$corpus" && SEMGREP_ENABLE_VERSION_CHECK=0 semgrep scan --metrics=off --disable-version-check --config "$rules" --json -q . > "$work/semgrep.json")
  versions="$versions, \"semgrep (crypto rules)\": \"$(semgrep --version 2>/dev/null | tail -1), semgrep-rules $(git -C "$SEMGREP_RULES" rev-parse --short HEAD)\""
  args+=(--semgrep "$work/semgrep.json")
fi
echo "$versions}" > "$work/versions.json"
md=()
if [ "${1:-}" = "--update" ]; then
  md=(--markdown "$src/docs/benchmark-comparison.md")
fi
python3 scripts/bench/compare.py "$corpus" "${args[@]}" --versions "$work/versions.json" --details --floor "${REWRAP_FLOOR:-0}" "${md[@]}"
echo "skipped tool-made samples for missing tools: $(tr '\n' ' ' < "$corpus/tools-skipped.txt")"
