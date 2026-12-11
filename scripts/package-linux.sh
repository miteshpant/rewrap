#!/usr/bin/env bash
# Builds .deb and .rpm packages from the Linux release archives in DIST
# (made by scripts/release-build.sh), for amd64 and arm64. The packages
# install rewrap, rewrap-server and rewrap-agent, with a systemd service for
# the agent (see packaging/linux). Reproducible: file times come from
# SOURCE_DATE_EPOCH, as for the archives.
#   scripts/package-linux.sh v1.2.3 dist
set -euo pipefail
version=${1:?usage: package-linux.sh VERSION DIST}
dist=$(cd "${2:?usage: package-linux.sh VERSION DIST}" && pwd)
src=$(cd "$(dirname "$0")/.." && pwd)
v=${version#v}
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$src" log -1 --format=%ct 2>/dev/null || echo 0)}
nfpm=(go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$src"
for arch in ${ARCHES:-amd64 arm64}; do
  archive="$dist/rewrap_${v}_linux_${arch}.tar.gz"
  [ -f "$archive" ] || { echo "missing $archive (run scripts/release-build.sh first)" >&2; exit 1; }
  tar -C "$work" -xzf "$archive"
  bin="$work/rewrap_${v}_linux_${arch}"
  sed -e "s|\${PKG_ARCH}|$arch|g" -e "s|\${PKG_VERSION}|$v|g" -e "s|\${PKG_BIN}|$bin|g" \
    packaging/linux/nfpm.yaml > "$work/nfpm-$arch.yaml"
  for fmt in deb rpm; do
    "${nfpm[@]}" package --config "$work/nfpm-$arch.yaml" --packager "$fmt" --target "$dist/" >/dev/null
  done
done
ls "$dist" | grep -E '\.(deb|rpm)$'
