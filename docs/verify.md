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
gh attestation verify rewrap_<version>_linux_amd64.tar.gz --repo miteshpant/rewrap
```

An SBOM attestation (SPDX) is attached the same way, and `rewrap.spdx.json`
and `rewrap.cdx.json` (CycloneDX) are published with each release.

## 2. Signed checksums

`SHA256SUMS` is signed with Sigstore keyless signing: the signature is bound
to the release workflow's identity, and recorded in the public Rekor
transparency log. No long-lived signing key exists that could leak.

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/miteshpant/rewrap/.github/workflows/release.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

## 3. Rebuild it yourself

Release binaries are reproducible: built with `-trimpath`, without VCS
stamping and with empty build IDs, so the same commit and Go version produce
identical bytes on any machine. A CI workflow checks this on every change by
building twice from different directories with separate caches.

```bash
git clone https://github.com/miteshpant/rewrap && cd rewrap
git checkout v<version>
./scripts/repro-check.sh v<version>      # builds twice and compares
```

Compare the printed hashes with the binaries in the release archive (use the
Go version named in `go.mod`).

## Container images

Images on `ghcr.io/miteshpant/rewrap` are signed with Sigstore and carry
build provenance and an SBOM:

```bash
cosign verify ghcr.io/miteshpant/rewrap:<version> \
  --certificate-identity-regexp '^https://github.com/miteshpant/rewrap/.github/workflows/docker.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/miteshpant/rewrap:<version> --repo miteshpant/rewrap
```

## What this does and does not prove

It proves the files were built from this repository's public source by its
release workflow and were not changed afterwards. It does not prove the
source is free of bugs: see the [threat model](threat-model.md) for what has
and has not been reviewed.

Releases made before signing was added (v0.1.0) have checksums only.
