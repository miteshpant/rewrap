#!/usr/bin/env bash
# Downloads a released rewrap binary for this runner and installs it only if
# its origin is verified: by the GitHub build attestation (gh, on every
# GitHub-hosted runner) or by the Sigstore signature on SHA256SUMS (cosign).
# A checksum alone proves nothing, since it comes from the same place as the
# archive. When neither tool is available the action builds from source.
# It installs the read-only rewrap-scanner (releases from v0.8.0 on), or the
# all-in-one rewrap for older releases, and names it in REWRAP_BIN for the
# later steps. Sets found=true on success.
set -euo pipefail
out="${RUNNER_TEMP:-/tmp}/rewrap-bin"
mkdir -p "$out"
echo "dir=$out" >> "$GITHUB_OUTPUT"

repo=miteshpant/rewrap
workflow="$repo/.github/workflows/release.yml"
# Fixed on purpose: the download location is not configurable, so a
# workflow variable cannot point the action at another server.
base="https://github.com/$repo/releases/download"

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
ext=tar.gz
[ "$os" = windows ] && ext=zip

if command -v gh >/dev/null && [ -n "${GH_TOKEN:-}" ]; then
  verifier=gh
elif command -v cosign >/dev/null; then
  verifier=cosign
else
  echo "Neither gh (with a token) nor cosign is available to verify the release; building from source."
  echo "found=false" >> "$GITHUB_OUTPUT"
  exit 0
fi

tmp="$(mktemp -d)"
fetch() { curl -fsSL --proto '=https' --retry 3 -o "$tmp/$1" "$base/$version/$1"; }
# The read-only scanner first; releases before v0.8.0 have only rewrap.
prog=""
for p in rewrap-scanner rewrap; do
  if fetch "${p}_${version#v}_${os}_${arch}.$ext"; then prog=$p; break; fi
done
name="${prog}_${version#v}_${os}_${arch}"
archive="$name.$ext"
if [ -z "$prog" ] || ! fetch SHA256SUMS || { [ "$verifier" = cosign ] && ! fetch SHA256SUMS.sigstore.json; }; then
  echo "No release asset for $version ($os/$arch) at $base/$version; building from source."
  echo "found=false" >> "$GITHUB_OUTPUT"
  exit 0
fi

if [ "$verifier" = gh ]; then
  gh attestation verify "$tmp/$archive" --repo "$repo" \
    --signer-workflow "$workflow" --source-ref "refs/tags/$version" >/dev/null \
    || { echo "::error::$archive is not attested by $workflow at $version; refusing to install it"; exit 1; }
else
  cosign verify-blob "$tmp/SHA256SUMS" --bundle "$tmp/SHA256SUMS.sigstore.json" \
    --certificate-identity "https://github.com/$workflow@refs/tags/$version" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null \
    || { echo "::error::SHA256SUMS for $version is not signed by $workflow; refusing to install"; exit 1; }
fi
if command -v sha256sum >/dev/null; then sum=(sha256sum -c -); else sum=(shasum -a 256 -c -); fi
(cd "$tmp" && grep " $archive\$" SHA256SUMS | "${sum[@]}") || { echo "::error::Checksum mismatch for $archive"; exit 1; }

if [ "$ext" = zip ]; then
  unzip -q "$tmp/$archive" -d "$tmp"
  cp "$tmp/$name/$prog.exe" "$out/$prog.exe"
else
  tar -xzf "$tmp/$archive" -C "$tmp"
  cp "$tmp/$name/$prog" "$out/$prog"
  chmod 755 "$out/$prog"
fi
echo "$out" >> "$GITHUB_PATH"
echo "REWRAP_BIN=$prog" >> "${GITHUB_ENV:-/dev/null}"
echo "found=true" >> "$GITHUB_OUTPUT"
echo "Installed $prog $version ($os/$arch), verified with $verifier."
