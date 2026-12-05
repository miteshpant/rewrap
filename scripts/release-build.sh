#!/usr/bin/env bash
# Builds the release archives for every target into OUTDIR, exactly as the
# release workflow does. Binaries and archives are reproducible: the same
# commit, version and Go version give identical bytes on any machine.
#   scripts/release-build.sh v1.2.3 dist
# VENDOR_PUBKEY (optional here, required by the release workflow) is the
# licence-verification key compiled into rewrap-server-ee.
set -euo pipefail
version=${1:?usage: release-build.sh VERSION OUTDIR}
out=$(mkdir -p "${2:?usage: release-build.sh VERSION OUTDIR}" && cd "$2" && pwd)
src=$(cd "$(dirname "$0")/.." && pwd)
targets=${TARGETS:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"}
export TZ=UTC LC_ALL=C
umask 022
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$src" log -1 --format=%ct 2>/dev/null || echo 0)}
mtime="@$epoch"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
: > "$out/BINARIES-SHA256SUMS"
cd "$src"
for target in $targets; do
  os=${target%/*}; arch=${target#*/}; ext=""
  [ "$os" = windows ] && ext=".exe"
  name="rewrap_${version#v}_${os}_${arch}"
  dir="$build/$name"
  mkdir -p "$dir/licenses"
  for cmd in rewrap rewrap-server rewrap-agent; do
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X github.com/miteshpant/rewrap.Version=$version" \
      -o "$dir/$cmd$ext" "./cmd/$cmd"
  done
  if [ "$os" = linux ]; then
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -tags ee -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X github.com/miteshpant/rewrap.Version=$version -X github.com/miteshpant/rewrap/ee/license.VendorPublicKey=${VENDOR_PUBKEY:-}" \
      -o "$dir/rewrap-server-ee" ./cmd/rewrap-server
    cp ee/LICENSE "$dir/Rewrap-Enterprise-License.txt"
  fi
  cp LICENSE LICENSING.md README.md THIRD_PARTY_NOTICES.md "$dir/"
  cp licenses/* "$dir/licenses/"
  (cd "$build" && find "$name" -maxdepth 1 -type f -name 'rewrap*' ! -name '*.txt' | sort | xargs sha256sum) >> "$out/BINARIES-SHA256SUMS"
  chmod -R u=rwX,go=rX "$dir"
  find "$dir" -exec touch -h -d "$mtime" {} +
  if [ "$os" = windows ]; then
    rm -f "$out/$name.zip"
    (cd "$build" && find "$name" | sort | zip -qX -@ "$out/$name.zip")
  else
    tar -C "$build" --sort=name --mtime="$mtime" --owner=0 --group=0 --numeric-owner \
      --format=gnu -cf - "$name" | gzip -n -9 > "$out/$name.tar.gz"
  fi
done
