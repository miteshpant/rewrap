#!/usr/bin/env bash
# Runs the scan, writes JSON/SARIF/Markdown reports, the job summary and
# step outputs. A --fail-on hit is reported as gate=tripped so later steps
# (SARIF upload, PR comment) still run before the action fails.
set -uo pipefail
# The read-only scanner the install step chose (rewrap for older releases).
bin="${REWRAP_BIN:-rewrap}"
dir="${RUNNER_TEMP:-/tmp}/rewrap-report"
mkdir -p "$dir"
json="$dir/rewrap.json"; sarif="$dir/rewrap.sarif"; md="$dir/rewrap.md"

args=(scan "${INPUT_PATH:-.}" --format json -o "$json" --secrecy-years "${INPUT_SECRECY_YEARS:-10}")
[ -n "${INPUT_FAIL_ON:-}" ] && args+=(--fail-on "$INPUT_FAIL_ON")
"$bin" "${args[@]}"
code=$?
case $code in
  0) gate=passed ;;
  3) gate=tripped ;;
  *) echo "::error title=Rewrap::scan failed (exit $code)"; exit "$code" ;;
esac

"$bin" report "$json" --format sarif -o "$sarif" || exit 1
"$bin" report "$json" --format markdown -o "$md" || exit 1

if command -v jq >/dev/null; then
  score=$(jq -r '.score' "$json")
  findings=$(jq -r '.summary.findings' "$json")
  qv=$(jq -r '.summary.quantum_vulnerable' "$json")
  assessment=$(jq -r '.assessment' "$json")
else
  score=$(sed -n 's/^  "score": \([0-9]*\).*/\1/p' "$json" | head -1)
  findings=$(sed -n 's/^    "findings": \([0-9]*\).*/\1/p' "$json" | head -1)
  qv=$(sed -n 's/^    "quantum_vulnerable": \([0-9]*\).*/\1/p' "$json" | head -1)
  assessment=$(sed -n 's/^  "assessment": "\([a-z]*\)".*/\1/p' "$json" | head -1)
fi
{
  echo "score=${score:-0}"
  echo "findings=${findings:-0}"
  echo "quantum-vulnerable=${qv:-0}"
  echo "assessment=${assessment:-none}"
  echo "report-file=$json"
  echo "sarif-file=$sarif"
  echo "summary-file=$md"
  echo "gate=$gate"
} >> "$GITHUB_OUTPUT"
cat "$md" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
if [ "${assessment:-none}" = none ]; then
  echo "::warning::Rewrap could not read anything in ${REWRAP_PATH:-the scanned path}: not assessed (this is not a clean result)."
elif [ "$assessment" = partial ]; then
  echo "::warning::Rewrap evidence is incomplete: some objects could not be read."
fi
echo "Exposure score ${score:-?}/100 (evidence: ${assessment:-none}): ${findings:-0} findings, ${qv:-0} quantum-vulnerable."
