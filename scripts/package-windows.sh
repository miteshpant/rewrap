#!/usr/bin/env bash
# Builds the Windows installer (rewrap_<version>_windows_amd64.msi) from the
# release archive in DIST, with wixl from msitools (apt install wixl).
# See packaging/windows/rewrap.wxs.
#   scripts/package-windows.sh v1.2.3 dist
set -euo pipefail
version=${1:?usage: package-windows.sh VERSION DIST}
dist=$(cd "${2:?usage: package-windows.sh VERSION DIST}" && pwd)
src=$(cd "$(dirname "$0")/.." && pwd)
v=${version#v}
# MSI versions are numeric: 1.2.3-rc.1 installs as 1.2.3.
msiv=${v%%-*}
[[ "$msiv" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "cannot make an MSI version from $version" >&2; exit 1; }
command -v wixl >/dev/null || { echo "wixl not found: apt install wixl" >&2; exit 1; }
archive="$dist/rewrap_${v}_windows_amd64.zip"
[ -f "$archive" ] || { echo "missing $archive (run scripts/release-build.sh first)" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$work" && unzip -q "$archive")
out="$dist/rewrap_${v}_windows_amd64.msi"
wixl --arch x64 -D Version="$msiv" -D Bin="$work/rewrap_${v}_windows_amd64" -o "$out" "$src/packaging/windows/rewrap.wxs"
echo "$(basename "$out")"
