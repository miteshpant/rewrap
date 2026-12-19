#!/usr/bin/env bash
# Checks the boundary between the binaries (docs/binaries.md): rewrap-scanner
# and rewrap-finder must link no code that changes data, reissues certificates, manages keys or
# files tickets. Run by CI; fails with the packages that crossed the line.
#   scripts/check-split.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mod=github.com/miteshpant/rewrap
forbidden=(
  "$mod/pkg/migrate"    # re-encrypts and replaces data
  "$mod/pkg/certlife"   # reissues and installs certificates
  "$mod/pkg/kms"        # wraps and unwraps keys with cloud KMS and HSMs
  "$mod/pkg/pgp"        # creates OpenPGP keys
  "$mod/pkg/agex"       # re-encrypts age files
  "$mod/pkg/cmsx"       # re-encrypts CMS messages
  "$mod/pkg/zipx"       # re-encrypts ZIP archives
  "$mod/pkg/tickets"    # writes to Jira and ServiceNow
  "$mod/ee"             # enterprise extensions (HSM and others)
)
bad=0
for variant in scanner finder; do
  deps=$(go list -deps -tags "rewrap_$variant" ./cmd/rewrap)
  for p in "${forbidden[@]}"; do
    if grep -qx -e "$p" -e "$p/.*" <<<"$deps"; then
      echo "rewrap-$variant links $p" >&2
      bad=1
    fi
  done
done
# The scanner's misuse command must not offer --fix.
if go run -tags rewrap_scanner ./cmd/rewrap misuse -h 2>&1 | grep -q -- '-fix'; then
  echo "rewrap-scanner misuse offers --fix" >&2
  bad=1
fi
[ "$bad" = 0 ] && echo "rewrap-scanner and rewrap-finder link none of: ${forbidden[*]##*/}"
exit "$bad"
