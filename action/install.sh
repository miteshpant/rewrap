#!/usr/bin/env bash
# Downloads a released rewrap binary for this runner. Sets found=true on
# success; otherwise the action builds from source.
set -euo pipefail
out="${RUNNER_TEMP:-/tmp}/rewrap-bin"
mkdir -p "$out"
echo "dir=$out" >> "$GITHUB_OUTPUT"

version="${REWRAP_VERSION:-}"
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Version '${version:-none}' is not a release tag; building from source."
  echo "found=false" >> "$GITHUB_OUTPUT"
  exit 0
fi

case "${RUNNER_OS:-Linux}" in
  Linux) os=linux ;; macOS) os=darwin ;; Windows) os=windows ;; *) os=linux ;;
esac
case "${RUNNER_ARCH:-X64}" in
  ARM64) arch=arm64 ;; *) arch=amd64 ;;
esac
name="rewrap_${version#v}_${os}_${arch}"
ext=tar.gz
[ "$os" = windows ] && ext=zip
url="${REWRAP_RELEASE_BASE:-https://github.com/miteshpant/rewrap/releases/download}/${version}/${name}.${ext}"
sums="${REWRAP_RELEASE_BASE:-https://github.com/miteshpant/rewrap/releases/download}/${version}/SHA256SUMS"

tmp="$(mktemp -d)"
if ! curl -fsSL --retry 3 -o "$tmp/$name.$ext" "$url" || ! curl -fsSL --retry 3 -o "$tmp/SHA256SUMS" "$sums"; then
  echo "No release asset at $url; building from source."
  echo "found=false" >> "$GITHUB_OUTPUT"
  exit 0
fi
if command -v sha256sum >/dev/null; then sum=(sha256sum -c -); else sum=(shasum -a 256 -c -); fi
(cd "$tmp" && grep " $name.$ext\$" SHA256SUMS | "${sum[@]}") || { echo "::error::Checksum mismatch for $name.$ext"; exit 1; }
if [ "$ext" = zip ]; then
  unzip -q "$tmp/$name.$ext" -d "$tmp"
  cp "$tmp/$name/rewrap.exe" "$out/rewrap.exe"
else
  tar -xzf "$tmp/$name.$ext" -C "$tmp"
  cp "$tmp/$name/rewrap" "$out/rewrap"
fi
echo "$out" >> "$GITHUB_PATH"
echo "found=true" >> "$GITHUB_OUTPUT"
echo "Installed rewrap $version ($os/$arch)."
