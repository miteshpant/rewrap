#!/usr/bin/env bash
# Downloads a released rewrap binary for this runner and installs it only if
# its origin is verified: by the GitHub build attestation (gh, on every
# GitHub-hosted runner) or by the Sigstore signature on SHA256SUMS (cosign).
# A checksum alone proves nothing, since it comes from the same place as the
# archive. When neither tool is available the action builds from source.
# Sets found=true on success.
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
name="rewrap_${version#v}_${os}_${arch}"
ext=tar.gz
[ "$os" = windows ] && ext=zip
archive="$name.$ext"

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
if ! fetch "$archive" || ! fetch SHA256SUMS || { [ "$verifier" = cosign ] && ! fetch SHA256SUMS.sigstore.json; }; then
  echo "No release asset at $base/$version/$archive; building from source."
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
  cp "$tmp/$name/rewrap.exe" "$out/rewrap.exe"
else
  tar -xzf "$tmp/$archive" -C "$tmp"
  cp "$tmp/$name/rewrap" "$out/rewrap"
  chmod 755 "$out/rewrap"
fi
echo "$out" >> "$GITHUB_PATH"
echo "found=true" >> "$GITHUB_OUTPUT"
echo "Installed rewrap $version ($os/$arch), verified with $verifier."
