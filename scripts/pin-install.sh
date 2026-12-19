#!/usr/bin/env bash
# Writes a copy of install.sh with a release's checksums built in, so the
# copy served from the docs site can check a download without cosign or gh.
# Only run it on a SHA256SUMS whose Sigstore signature has been verified
# (the docs workflow does this first).
#   scripts/pin-install.sh v0.2.0 SHA256SUMS docs/install.sh
set -euo pipefail
version=${1:?usage: pin-install.sh VERSION SHA256SUMS OUT}
sums=${2:?usage: pin-install.sh VERSION SHA256SUMS OUT}
out=${3:?usage: pin-install.sh VERSION SHA256SUMS OUT}
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a release version: $version" >&2; exit 1; }
src="$(cd "$(dirname "$0")/.." && pwd)/install.sh"

# Only the Linux and macOS archives, one "<sha256>  <file>" per line.
pinned=$(grep -E "^[0-9a-f]{64}  rewrap(-finder|-scanner|-remediator)?_${version#v}_(linux|darwin)_(amd64|arm64)\.tar\.gz$" "$sums" || true)
n=$(printf '%s\n' "$pinned" | grep -c .)
# 4 archives (rewrap) before the split binaries, 16 since.
[ "$n" -eq 4 ] || [ "$n" -eq 16 ] || { echo "expected 4 or 16 Linux and macOS archives in $sums, found $n" >&2; exit 1; }

grep -q '^PINNED_VERSION=""$' "$src" && grep -q '^PINNED_SUMS=""$' "$src" \
  || { echo "install.sh has no empty PINNED_VERSION and PINNED_SUMS lines" >&2; exit 1; }
# Through the environment, not awk -v: BSD awk (macOS) rejects newlines
# in -v values.
PIN_VERSION="$version" PIN_SUMS="$pinned" awk '
  $0 == "PINNED_VERSION=\"\"" { print "PINNED_VERSION=\"" ENVIRON["PIN_VERSION"] "\""; next }
  $0 == "PINNED_SUMS=\"\""    { print "PINNED_SUMS=\"" ENVIRON["PIN_SUMS"] "\""; next }
  { print }
' "$src" > "$out"
chmod 755 "$out"
