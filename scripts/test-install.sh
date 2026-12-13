#!/usr/bin/env bash
# Runs install.sh against the latest real release, once for each way it can
# check a download: the Sigstore signature (cosign), the GitHub attestation
# (gh), and the checksums built into the copy the docs site serves. Then
# checks that it refuses a tampered archive and a missing verifier.
#   GH_TOKEN=... scripts/test-install.sh     (needs cosign and gh)
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The newest release whose Linux and macOS archives are uploaded: what the
# installer gives while a just-published release is still building.
latest=$(gh api repos/miteshpant/rewrap/releases/latest --jq .tag_name)
tag=$(gh api "repos/miteshpant/rewrap/releases?per_page=10" --jq \
  '[.[] | select(.draft|not) | select(.prerelease|not) | select([.assets[].name] | index("SHA256SUMS.sigstore.json"))][0].tag_name')
echo "Latest release: $latest; newest with its files uploaded: $tag"

# A PATH with only the tools install.sh needs, without cosign or gh.
bare="$work/bare"
mkdir -p "$bare"
for t in sh curl tar gzip uname awk mktemp id cut mkdir cp chmod mv rm printf sha256sum shasum cat; do
  p=""
  for d in /bin /usr/bin; do [ -x "$d/$t" ] && { p="$d/$t"; break; }; done
  [ -n "$p" ] || p=$(command -v "$t" || true)
  if [ -n "$p" ]; then ln -s "$p" "$bare/$t"; fi
done

run() { # name, PATH, script, [extra env...]
  local name=$1 path=$2 script=$3; shift 3
  # A fresh directory per install: macOS can kill a newly written binary
  # placed where another one was executed moments before.
  local dir="$work/bin-$name"
  env -i HOME="$work" PATH="$path" REWRAP_INSTALL_DIR="$dir" "$@" sh "$script" 2> "$work/log" \
    || { cat "$work/log"; echo "FAIL: $name: install failed"; exit 1; }
  local got
  got=$("$dir/rewrap" version 2>&1) || true
  case "$got" in
    "rewrap $tag"*) ;;
    *) cat "$work/log"; echo "FAIL: $name: rewrap version printed: $got"; exit 1 ;;
  esac
  grep "Checked with" "$work/log"
  echo "ok: $name"
}

run cosign "$(dirname "$(command -v cosign)"):$bare" "$src/install.sh"
run gh "$(dirname "$(command -v gh)"):$bare" "$src/install.sh" GH_TOKEN="$GH_TOKEN"

# Fallback: if the latest release has no files yet, the installer takes the
# newest one that has them. Simulated with a latest release that does not
# exist.
sed 's|^    version="${url##\*/}"$|    version=v99.0.0|' "$src/install.sh" > "$work/unbuilt.sh"
grep -q 'version=v99.0.0' "$work/unbuilt.sh" || { echo "FAIL: could not simulate an unbuilt release"; exit 1; }
run fallback "$(dirname "$(command -v cosign)"):$bare" "$work/unbuilt.sh"
grep -q "installing $tag instead" "$work/log" || { cat "$work/log"; echo "FAIL: fallback: no notice"; exit 1; }

# A latest release with a malformed tag (v.0.5.1 was published once by
# mistake) is skipped the same way; a malformed version asked for by name
# is still refused.
sed 's|^    version="${url##\*/}"$|    version=v.99.0.0|' "$src/install.sh" > "$work/badtag.sh"
grep -q 'version=v.99.0.0' "$work/badtag.sh" || { echo "FAIL: could not simulate a malformed tag"; exit 1; }
run badtag "$(dirname "$(command -v cosign)"):$bare" "$work/badtag.sh"
grep -q "is not a version tag" "$work/log" || { cat "$work/log"; echo "FAIL: badtag: no notice"; exit 1; }
if env -i HOME="$work" PATH="$bare" REWRAP_INSTALL_DIR="$work/no" REWRAP_VERSION=v.0.5.1 sh "$src/install.sh" 2>/dev/null; then
  echo "FAIL: installed a malformed version asked for by name"; exit 1
fi

gh release download "$tag" -R miteshpant/rewrap -D "$work/rel" -p SHA256SUMS -p SHA256SUMS.sigstore.json
cosign verify-blob "$work/rel/SHA256SUMS" --bundle "$work/rel/SHA256SUMS.sigstore.json" \
  --certificate-identity "https://github.com/miteshpant/rewrap/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
"$src/scripts/pin-install.sh" "$tag" "$work/rel/SHA256SUMS" "$work/pinned.sh"
run pinned "$bare" "$work/pinned.sh"

# Refusals: no verifier for the repository copy, and a wrong pinned checksum.
if env -i HOME="$work" PATH="$bare" REWRAP_INSTALL_DIR="$work/no" sh "$src/install.sh" 2>/dev/null; then
  echo "FAIL: installed without any way to check the download"; exit 1
fi
sed -E "s/[0-9a-f]{64}/$(printf '0%.0s' $(seq 64))/g" "$work/pinned.sh" > "$work/bad.sh"
if env -i HOME="$work" PATH="$bare" REWRAP_INSTALL_DIR="$work/no" sh "$work/bad.sh" 2>/dev/null; then
  echo "FAIL: installed an archive whose checksum does not match"; exit 1
fi
[ ! -e "$work/no/rewrap" ] || { echo "FAIL: a refused install left a binary"; exit 1; }
echo "ok: refusals"
