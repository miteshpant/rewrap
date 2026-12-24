#!/bin/sh
# Installs the rewrap command-line tool on Linux or macOS, after checking
# that the release really came from this project's release workflow.
#
#   curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh
#
# Options (environment variables):
#   REWRAP_VERSION=v0.2.0      install this release instead of the latest
#                              (the latest is used only once its files are
#                              uploaded; until then, the release before it)
#   REWRAP_INSTALL_DIR=DIR     install here (default ~/.local/bin, or
#                              /usr/local/bin when run as root)
#   REWRAP_BINARY=NAME         rewrap (default, every command), or one of
#                              rewrap-finder, rewrap-scanner (read-only),
#                              rewrap-remediator and rewrap-agentwatch
#                              (docs/binaries.md)
#
# How the download is checked, strongest first:
#   1. cosign installed: the Sigstore signature on SHA256SUMS must name this
#      repository's release workflow at the release tag.
#   2. gh installed and signed in: the GitHub build attestation must name
#      the same workflow and tag.
#   3. Neither: the checksums below, which the docs site build copied from a
#      release it had verified with cosign. They only cover the release that
#      was current when the site was built.
# A checksum downloaded next to the archive proves nothing on its own, so
# with none of the three the script stops instead of installing.
set -eu

repo=miteshpant/rewrap
workflow="$repo/.github/workflows/release.yml"
base="https://github.com/$repo/releases/download"

# Filled in by the docs site build (scripts/pin-install.sh). Empty in the
# copy kept in the repository.
PINNED_VERSION=""
PINNED_SUMS=""

say() { printf '%s\n' "$*" >&2; }
die() { say "rewrap install: $*"; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "this script needs $1"; }
need curl
need tar
need uname

bin="${REWRAP_BINARY:-rewrap}"
case "$bin" in
  rewrap | rewrap-finder | rewrap-scanner | rewrap-remediator | rewrap-agentwatch) ;;
  *) die "REWRAP_BINARY must be rewrap, rewrap-finder, rewrap-scanner, rewrap-remediator or rewrap-agentwatch" ;;
esac

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die "unsupported system $(uname -s). On Windows, download the zip from https://github.com/$repo/releases or use Docker." ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported processor $(uname -m)" ;;
esac

version="${REWRAP_VERSION:-}"
latest=""
if [ -z "$version" ]; then
  if [ -n "$PINNED_VERSION" ]; then
    version="$PINNED_VERSION"
  else
    # The latest-release page redirects to /releases/tag/vX.Y.Z.
    url=$(curl -fsSIL -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") \
      || die "could not find the latest release"
    version="${url##*/}"
    latest=yes
  fi
fi
valid_tag() {
  case "$1" in v[0-9]*.[0-9]*.[0-9]*) ;; *) return 1 ;; esac
  case "$1" in *[!0-9A-Za-z.v-]*) return 1 ;; esac
}
# A latest release whose tag is not a version (a typo such as v.1.2.3) is
# skipped like one still being published; a version asked for by name must
# be valid.
badtag=""
if ! valid_tag "$version"; then
  [ -n "$latest" ] || die "'$version' is not a release version (expected vX.Y.Z)"
  badtag=yes
fi

# A release is published a few minutes before its build has uploaded the
# files. Asked for the latest one in that window, install the newest release
# whose archive and signature are already there, and say so. A version asked
# for by name is never swapped.
has_files() { # tag
  for f in "${bin}_${1#v}_${os}_${arch}.tar.gz" SHA256SUMS SHA256SUMS.sigstore.json; do
    # GitHub answers a release file with a redirect to its storage, or 404.
    # The redirect is not followed: signed storage links can refuse HEAD.
    code=$(curl -sSI --proto '=https' --tlsv1.2 -o /dev/null -w '%{http_code}' "$base/$1/$f") || return 1
    case "$code" in 2?? | 3??) ;; *) return 1 ;; esac
  done
}
if [ -n "$latest" ] && { [ -n "$badtag" ] || ! has_files "$version"; }; then
  newest=$version
  if [ -n "$badtag" ]; then
    say "rewrap install: the latest release, '$newest', is not a version tag; looking for the newest one that is."
  else
    say "rewrap install: $newest is still being published; looking for the release before it."
  fi
  # The releases feed on github.com, newest first; the API as a fallback
  # (its unauthenticated limit is easily reached from a shared address).
  tags=""
  if feed=$(curl -fsL --proto '=https' --tlsv1.2 --retry 3 "https://github.com/$repo/releases.atom" 2>/dev/null); then
    tags=$(printf '%s\n' "$feed" | awk '{
      while (match($0, /releases\/tag\/v[0-9]+\.[0-9]+\.[0-9]+"/)) {
        t = substr($0, RSTART + 13, RLENGTH - 14); if (!seen[t]++) print t
        $0 = substr($0, RSTART + RLENGTH)
      } }')
  fi
  if [ -z "$tags" ] && list=$(curl -fsSL --proto '=https' --tlsv1.2 "https://api.github.com/repos/$repo/releases?per_page=10"); then
    tags=$(printf '%s\n' "$list" | awk -F'"' '$2 == "tag_name" && $4 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ { print $4 }')
  fi
  [ -n "$tags" ] || die "could not list releases; try again in a few minutes"
  version=""
  for t in $tags; do
    [ "$t" = "$newest" ] && continue
    if has_files "$t"; then version=$t; break; fi
  done
  [ -n "$version" ] || die "no release has a download for $os/$arch yet; try again in a few minutes"
  if [ -n "$badtag" ]; then
    say "rewrap install: installing $version instead."
  else
    say "rewrap install: installing $version instead. Run this again in a few minutes for $newest."
  fi
fi

name="${bin}_${version#v}_${os}_${arch}"
archive="$name.tar.gz"

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "this script needs sha256sum or shasum"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
fetch() {
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$tmp/$1" "$base/$version/$1" \
    || die "could not download $1 for $version"
}

method=""
if command -v cosign >/dev/null 2>&1; then
  method=cosign
elif command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  method=gh
elif [ -n "$PINNED_SUMS" ] && [ "$version" = "$PINNED_VERSION" ]; then
  method=pinned
else
  say "rewrap install: cannot check where the download would come from."
  say "Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/)"
  say "or the GitHub CLI (signed in), then run this again. Or install with"
  say "Homebrew (brew install miteshpant/tap/rewrap) or Docker (ghcr.io/$repo)."
  if [ -n "$PINNED_VERSION" ]; then
    say "On its own, this script can only check $PINNED_VERSION; you asked for $version."
  fi
  exit 1
fi

say "Downloading $bin $version for $os/$arch..."
fetch "$archive"
fetch SHA256SUMS

expected=""
case "$method" in
  cosign)
    fetch SHA256SUMS.sigstore.json
    cosign verify-blob "$tmp/SHA256SUMS" --bundle "$tmp/SHA256SUMS.sigstore.json" \
      --certificate-identity "https://github.com/$workflow@refs/tags/$version" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 \
      || die "SHA256SUMS for $version is not signed by $workflow. Not installing."
    checked="Sigstore signature (cosign)"
    ;;
  gh)
    gh attestation verify "$tmp/$archive" --repo "$repo" \
      --signer-workflow "$workflow" --source-ref "refs/tags/$version" >/dev/null 2>&1 \
      || die "$archive is not attested by $workflow at $version. Not installing."
    checked="GitHub build attestation (gh)"
    ;;
  pinned)
    expected=$(printf '%s\n' "$PINNED_SUMS" | awk -v f="$archive" '$2 == f { print $1 }')
    [ -n "$expected" ] || die "no pinned checksum for $archive"
    checked="checksum published with the docs site, verified there with Sigstore"
    ;;
esac

if [ -z "$expected" ]; then
  expected=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$expected" ] || die "$archive is not listed in SHA256SUMS"
fi
[ "$(sha256 "$tmp/$archive")" = "$expected" ] || die "checksum mismatch for $archive. Not installing."

tar -xzf "$tmp/$archive" -C "$tmp"
[ -f "$tmp/$name/$bin" ] || die "$archive does not contain $bin"

dir="${REWRAP_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ "$(id -u)" = 0 ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
# Copy to a temporary name and rename, so a running rewrap is never left
# half-written.
cp "$tmp/$name/$bin" "$dir/.$bin.new"
chmod 755 "$dir/.$bin.new"
mv -f "$dir/.$bin.new" "$dir/$bin"

say "Installed $bin $version to $dir/$bin"
say "Checked with: $checked"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "Add $dir to your PATH, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
say ""
case "$bin" in
  rewrap-finder) say "Try it:  rewrap-finder discover --path ~/Documents -o sources.json" ;;
  rewrap-remediator) say "Try it:  rewrap-remediator plan ~/Documents" ;;
  rewrap-agentwatch) say "Try it:  rewrap-agentwatch agents" ;;
  *) say "Try it:  $bin scan ~/Documents -o report.html" ;;
esac
