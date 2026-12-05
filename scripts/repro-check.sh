#!/usr/bin/env bash
# Builds the release binaries twice, from two copies of the source in
# different directories, and fails if any output differs. Release builds use
# -trimpath and no build IDs, so the same commit and Go version must produce
# identical bytes. Each build uses its own empty build cache.
set -euo pipefail
version=${1:-repro-check}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
  local src=$1 out=$2
  mkdir -p "$out"
  for target in linux/amd64 darwin/arm64 windows/amd64; do
    os=${target%/*}; arch=${target#*/}
    for cmd in rewrap rewrap-server rewrap-agent; do
      (cd "$src" && CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
        -ldflags "-s -w -buildid= -X github.com/miteshpant/rewrap.Version=$version" \
        -o "$out/${cmd}_${os}_${arch}" ./cmd/$cmd)
    done
  done
}
for n in a b; do
  mkdir -p "$work/src-$n/nested-$n"
  git archive HEAD | tar -x -C "$work/src-$n/nested-$n"
done
GOCACHE="$work/cache-a" build "$work/src-a/nested-a" "$work/out-a"
GOCACHE="$work/cache-b" build "$work/src-b/nested-b" "$work/out-b"
(cd "$work/out-a" && sha256sum * | sort) > "$work/a.sum"
(cd "$work/out-b" && sha256sum * | sort) > "$work/b.sum"
if diff "$work/a.sum" "$work/b.sum"; then
  echo "reproducible: $(wc -l < "$work/a.sum") binaries identical"
  cat "$work/a.sum"
else
  echo "builds differ" >&2
  exit 1
fi
