#!/usr/bin/env bash
# Builds the release archives twice, from two copies of the source in
# different directories with separate build caches, and fails if any output
# differs. Pass the release tag to check a release:
#   git checkout v1.2.3 && ./scripts/repro-check.sh v1.2.3
# then compare the printed BINARIES-SHA256SUMS with the one published with
# the release (the enterprise server also needs VENDOR_PUBKEY set to the
# published vendor key to match).
set -euo pipefail
version=${1:-v0.0.0-repro}
work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
for n in a b; do
  mkdir -p "$work/src-$n/nested-$n"
  git archive HEAD | tar -x -C "$work/src-$n/nested-$n"
  GOCACHE="$work/cache-$n" "$work/src-$n/nested-$n/scripts/release-build.sh" "$version" "$work/out-$n"
  (cd "$work/out-$n" && sha256sum * | sort) > "$work/$n.sum"
done
if diff "$work/a.sum" "$work/b.sum"; then
  echo "reproducible: $(wc -l < "$work/a.sum") files identical"
  cat "$work/out-a/BINARIES-SHA256SUMS"
else
  echo "builds differ" >&2
  exit 1
fi
