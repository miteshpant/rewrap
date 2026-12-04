#!/usr/bin/env bash
# Runs the scan, writes JSON/SARIF/Markdown reports, the job summary and
# step outputs. A --fail-on hit is reported as gate=tripped so later steps
# (SARIF upload, PR comment) still run before the action fails.
set -uo pipefail
dir="${RUNNER_TEMP:-/tmp}/rewrap-report"
mkdir -p "$dir"
json="$dir/rewrap.json"; sarif="$dir/rewrap.sarif"; md="$dir/rewrap.md"

args=(scan "${INPUT_PATH:-.}" --format json -o "$json" --secrecy-years "${INPUT_SECRECY_YEARS:-5}")
[ -n "${INPUT_FAIL_ON:-}" ] && args+=(--fail-on "$INPUT_FAIL_ON")
rewrap "${args[@]}"
code=$?
case $code in
  0) gate=passed ;;
  3) gate=tripped ;;
  *) echo "::error title=Rewrap::scan failed (exit $code)"; exit "$code" ;;
esac

rewrap report "$json" --format sarif -o "$sarif" || exit 1
rewrap report "$json" --format markdown -o "$md" || exit 1

if command -v jq >/dev/null; then
  score=$(jq -r '.score' "$json")
  findings=$(jq -r '.summary.findings' "$json")
  qv=$(jq -r '.summary.quantum_vulnerable' "$json")
else
  score=$(sed -n 's/^  "score": \([0-9]*\).*/\1/p' "$json" | head -1)
  findings=$(sed -n 's/^    "findings": \([0-9]*\).*/\1/p' "$json" | head -1)
  qv=$(sed -n 's/^    "quantum_vulnerable": \([0-9]*\).*/\1/p' "$json" | head -1)
fi
{
  echo "score=${score:-0}"
  echo "findings=${findings:-0}"
  echo "quantum-vulnerable=${qv:-0}"
  echo "report-file=$json"
  echo "sarif-file=$sarif"
  echo "summary-file=$md"
  echo "gate=$gate"
} >> "$GITHUB_OUTPUT"
cat "$md" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "Exposure score ${score:-?}/100: ${findings:-0} objects with cryptography, ${qv:-0} quantum-vulnerable."
