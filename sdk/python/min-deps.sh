#!/usr/bin/env bash
# Runs the SDK tests against the oldest dependency versions pyproject.toml
# allows, so a floor that is too low (one that installs but cannot run) is
# caught. Run from sdk/python in a fresh virtual environment.
set -euo pipefail
cd "$(dirname "$0")"
floor=$(python3 -c 'import re,tomllib;d=tomllib.load(open("pyproject.toml","rb"));print(*[re.sub(r">=","==",x) for x in d["project"]["dependencies"]])')
echo "minimum versions: $floor"
pip install -q $floor
pip install -q --no-deps -e .
pip install -q "pytest>=8"
python -m pytest -q
