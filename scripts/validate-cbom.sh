#!/usr/bin/env bash
# Checks Rewrap's CycloneDX CBOM output against the official CycloneDX 1.6
# JSON schema, using the CycloneDX project's own validator. Dependency-Track,
# CBOMkit and other consumers reject documents that fail it.
#   scripts/validate-cbom.sh        (needs Go and Python 3)
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q "cyclonedx-python-lib[json-validation]==11.14.0"
go build -o "$work/rewrap" "$src/cmd/rewrap"
r="$work/rewrap"

"$r" demo "$work/demo" >/dev/null
"$r" scan "$work/demo/data" --format cyclonedx -o "$work/demo.cdx.json" 2>/dev/null
"$r" scan "$src" --format cyclonedx -o "$work/source.cdx.json" 2>/dev/null
"$r" scan "$work/demo/data" --format cyclonedx-files -o "$work/demo-files.cdx.json" 2>/dev/null
# A crypto-agility drill's CBOM: the affected findings with their switch paths.
"$r" scan "$work/demo/data" --format json -o "$work/demo-scan.json" 2>/dev/null || true
"$r" drill "$work/demo-scan.json" --format cyclonedx -o "$work/drill.cdx.json" 2>/dev/null
# Import other tools' CBOMs and export them again.
for f in "$src"/pkg/cbom/testdata/cyclonedx-examples/*.json; do
  n=$(basename "$f" .json)
  "$r" import-cbom --vendor example "$f" -o "$work/imp-$n.json" 2>/dev/null
  "$r" report "$work/imp-$n.json" --format cyclonedx -o "$work/reexport-$n.cdx.json" 2>/dev/null
done

"$work/venv/bin/python" - "$work"/*.cdx.json <<'PY'
import sys
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
v = JsonStrictValidator(SchemaVersion.V1_6)
bad = 0
for path in sys.argv[1:]:
    err = v.validate_str(open(path).read())
    name = path.rsplit("/", 1)[-1]
    if err is None:
        print("valid  ", name)
    else:
        bad += 1
        print("INVALID", name, err)
sys.exit(1 if bad else 0)
PY
