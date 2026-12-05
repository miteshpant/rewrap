# Verify a release

Rewrap touches keys and sensitive data, so you should not have to trust a
download. Every release can be checked three independent ways. Run
`rewrap version --verify` to print the running binary's SHA-256 and these
commands filled in for its version.

## 1. Build provenance

Each release archive has a signed [SLSA](https://slsa.dev) build provenance
attestation, created by GitHub Actions when the release workflow built it. It
proves the archive came from this repository's workflow at a specific commit.

```bash
gh attestation verify rewrap_<version>_linux_amd64.tar.gz --repo miteshpant/rewrap \
  --signer-workflow miteshpant/rewrap/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
```

`--signer-workflow` and `--source-ref` matter: without them, an attestation
made by any workflow in the repository, on any branch, would also pass.

An SBOM attestation (SPDX) is attached the same way to every archive (Linux,
macOS and Windows), and `rewrap.spdx.json`
and `rewrap.cdx.json` (CycloneDX) are published with each release.

## 2. Signed checksums

`SHA256SUMS` is signed with Sigstore keyless signing: the signature is bound
to the release workflow's identity, and recorded in the public Rekor
transparency log. No long-lived signing key exists that could leak.

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/miteshpant/rewrap/.github/workflows/release.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

Use the exact identity, not a pattern: a pattern such as `release.yml@.*`
also accepts a signature made by the workflow on a branch, before review.

## 3. Rebuild it yourself

Release binaries and archives are reproducible: built by
`scripts/release-build.sh` with `-trimpath`, without VCS stamping and with
empty build IDs, and archived with fixed timestamps, owners, modes and file
order. The same commit and Go version produce identical bytes on any machine.
A CI workflow checks this on every change by building all six targets twice
from different directories with separate caches.

```bash
git clone https://github.com/miteshpant/rewrap && cd rewrap
git checkout v<version>
./scripts/repro-check.sh v<version>      # builds twice and compares
```

Compare the printed hashes with `BINARIES-SHA256SUMS` from the release (Go
selects the toolchain named on the `toolchain` line of `go.mod`). `rewrap-server-ee` embeds the licence
vendor key, published with each release as `VENDOR-PUBKEY.txt` (covered by
the signed `SHA256SUMS`); set `VENDOR_PUBKEY="$(cat VENDOR-PUBKEY.txt)"` before
running the check. Every other binary matches as is.

## Container images

Images on `ghcr.io/miteshpant/rewrap` are signed with Sigstore and carry
build provenance and an SBOM:

```bash
cosign verify ghcr.io/miteshpant/rewrap:<version> \
  --certificate-identity https://github.com/miteshpant/rewrap/.github/workflows/docker.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/miteshpant/rewrap:<version> --repo miteshpant/rewrap \
  --signer-workflow miteshpant/rewrap/.github/workflows/docker.yml \
  --source-ref refs/tags/v<version>
```

The `latest` and `sha-…` images are built from `main`, so their identity ends
in `@refs/heads/main` instead.

## What this does and does not prove

It proves the files were built from this repository's public source by its
release workflow and were not changed afterwards. It does not prove the
source is free of bugs: see the [threat model](threat-model.md) for what has
and has not been reviewed.

Releases made before signing was added (v0.1.0) have checksums only.
