#!/usr/bin/env bash
# Tests action/install.sh with stub curl, gh and cosign commands.
#   bash action/install_test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A fake release: an archive and its SHA256SUMS, served by a stub curl
# that records every URL it is asked for.
rel="$work/release"; mkdir -p "$rel/rewrap_1.2.3_linux_amd64"
printf '#!/bin/sh\necho fake rewrap\n' > "$rel/rewrap_1.2.3_linux_amd64/rewrap"
chmod 644 "$rel/rewrap_1.2.3_linux_amd64/rewrap"  # the installer sets the mode itself
tar -C "$rel" -czf "$rel/rewrap_1.2.3_linux_amd64.tar.gz" rewrap_1.2.3_linux_amd64
(cd "$rel" && sha256sum rewrap_1.2.3_linux_amd64.tar.gz > SHA256SUMS)
echo bundle > "$rel/SHA256SUMS.sigstore.json"

# run NAME [gh|cosign|none] [gh-result] [extra env...]
run() {
  local name=$1 tool=$2 verdict=$3; shift 3
  local bin="$work/$name/bin"; mkdir -p "$bin"
  cat > "$bin/curl" <<CURL
#!/usr/bin/env bash
out=""; url=""
while [ \$# -gt 0 ]; do case "\$1" in -o) out=\$2; shift 2;; -*) shift;; *) url=\$1; shift;; esac; done
echo "\$url" >> "$work/$name/urls"
cp "$rel/\${url##*/}" "\$out"
CURL
  if [ "$tool" = gh ]; then
    printf '#!/usr/bin/env bash\necho "$*" >> "%s"\nexit %s\n' "$work/$name/gh-args" "$verdict" > "$bin/gh"
  fi
  if [ "$tool" = cosign ]; then
    printf '#!/usr/bin/env bash\necho "$*" >> "%s"\nexit %s\n' "$work/$name/cosign-args" "$verdict" > "$bin/cosign"
  fi
  chmod +x "$bin"/*
  # Only the stubs plus the basic tools: no real gh or cosign.
  local sys="$work/sys"; mkdir -p "$sys"
  for t in bash sh env mkdir mktemp cp tar gzip grep sha256sum shasum cat rm sed dirname unzip chmod; do
    p=$(command -v "$t") && ln -sf "$p" "$sys/$t"
  done
  : > "$work/$name/out"; : > "$work/$name/path"
  env -i PATH="$bin:$sys" HOME="$work" RUNNER_TEMP="$work/$name" RUNNER_OS=Linux RUNNER_ARCH=X64 \
    GITHUB_OUTPUT="$work/$name/out" GITHUB_PATH="$work/$name/path" REWRAP_VERSION=v1.2.3 "$@" \
    bash "$here/install.sh" > "$work/$name/log" 2>&1
  echo $? > "$work/$name/code"
}
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; sed 's/^/     /' "$work/$3/log"; fi; }

run gh-ok gh 0 GH_TOKEN=t
check "verified by gh attestation: installed" 'grep -q found=true "$work/gh-ok/out" && [ -x "$work/gh-ok/rewrap-bin/rewrap" ]' gh-ok
check "gh checks the exact signer workflow and tag" 'grep -q -- "--signer-workflow miteshpant/rewrap/.github/workflows/release.yml" "$work/gh-ok/gh-args" && grep -q -- "--source-ref refs/tags/v1.2.3" "$work/gh-ok/gh-args"' gh-ok

run gh-bad gh 1 GH_TOKEN=t
check "failed attestation: step fails, nothing installed" '[ "$(cat "$work/gh-bad/code")" != 0 ] && ! grep -q found=true "$work/gh-bad/out" && [ ! -e "$work/gh-bad/rewrap-bin/rewrap" ]' gh-bad

run cosign-ok cosign 0
check "verified by cosign: installed" 'grep -q found=true "$work/cosign-ok/out"' cosign-ok
check "cosign checks the exact identity" 'grep -q -- "--certificate-identity https://github.com/miteshpant/rewrap/.github/workflows/release.yml@refs/tags/v1.2.3" "$work/cosign-ok/cosign-args"' cosign-ok

run cosign-bad cosign 1
check "failed signature: step fails" '[ "$(cat "$work/cosign-bad/code")" != 0 ] && ! grep -q found=true "$work/cosign-bad/out"' cosign-bad

run none none 0
check "no way to verify: builds from source instead" '[ "$(cat "$work/none/code")" = 0 ] && grep -q found=false "$work/none/out" && [ ! -e "$work/none/rewrap-bin/rewrap" ]' none

run base gh 0 GH_TOKEN=t REWRAP_RELEASE_BASE=https://evil.example/dl
check "REWRAP_RELEASE_BASE cannot redirect the download" '! grep -q evil "$work/base/urls" && grep -q "^https://github.com/miteshpant/rewrap/releases/download/v1.2.3/" "$work/base/urls"' base

exit $fail
