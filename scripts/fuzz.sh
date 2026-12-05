#!/usr/bin/env bash
# Runs every Go fuzz target in the module for FUZZTIME each (default 2m).
# A crash leaves its input under the package's testdata/fuzz/<Target>/ and
# makes the script exit non-zero after all targets have run.
set -uo pipefail
FUZZTIME=${FUZZTIME:-2m}
status=0
while IFS=: read -r file target; do
  pkg=./$(dirname "$file")
  echo "::group::$pkg $target"
  if ! go test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$FUZZTIME"; then
    echo "::error::fuzz target $target in $pkg failed"
    status=1
  fi
  echo "::endgroup::"
done < <(grep -rhoE --include='*_test.go' -H '^func (Fuzz[A-Za-z0-9_]+)' . | sed -E 's#^\./##; s#:func #:#')
exit $status
