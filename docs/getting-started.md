# Getting started

## Install

=== "Linux and macOS"

    ```bash
    curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh
    ```

    Installs the latest release to `~/.local/bin` (or `/usr/local/bin` as
    root). The script only installs a release it can prove came from this
    project's release workflow: it checks the Sigstore signature if you have
    `cosign`, the GitHub build attestation if you have `gh` signed in, and
    otherwise checksums that the docs site copied from a release it had
    verified. In the few minutes after a release is published, before its
    files are uploaded, it installs the release before it and says so. Set
    `REWRAP_VERSION=v0.5.1` for a specific release, or
    `REWRAP_INSTALL_DIR` to install elsewhere.
    [Read the script](https://github.com/miteshpant/rewrap/blob/main/install.sh)
    before you run it.

=== "Homebrew"

    ```bash
    brew install miteshpant/tap/rewrap
    ```

    The formula is updated by the release workflow and pins the checksum
    of each archive.

=== "Go"

    ```bash
    go install github.com/miteshpant/rewrap/cmd/rewrap@latest
    ```

=== "Windows"

    Download `rewrap_<version>_windows_amd64.zip` (or `arm64`) from
    [Releases](https://github.com/miteshpant/rewrap/releases), check it as
    in [Verify a release](verify.md), and put `rewrap.exe` on your `PATH`.
    Or use Docker.

=== "Docker"

    ```bash
    docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap scan /data
    ```

=== "Codespaces"

    Open [a Codespace](https://codespaces.new/miteshpant/rewrap): Rewrap is
    installed and demo data is generated in `/workspaces/rewrap-demo`.

## Run the demo

```bash
rewrap demo                                  # creates ./rewrap-demo
rewrap scan rewrap-demo/data                 # summary in the terminal
rewrap scan rewrap-demo/data -o report.html  # shareable report
rewrap plan rewrap-demo/data --keyring rewrap-demo/keys/keyring.json \
  --pgp-key rewrap-demo/keys/pgp-private.asc
rewrap migrate rewrap-demo/data --keyring rewrap-demo/keys/keyring.json \
  --pgp-key rewrap-demo/keys/pgp-private.asc --yes
rewrap scan rewrap-demo/data                 # the score goes up
```

The demo data contains legacy RWP backups (X25519), OpenPGP archives (RSA),
certificates (RSA-1024, ECDSA), unencrypted private keys, JWE tokens
(RSA1_5, RSA-OAEP), a ZipCrypto archive and an `openssl enc` file.

### Against S3 (MinIO)

With Docker installed, run the whole flow against a local MinIO:

```bash
docker compose -f demo/compose.yml up --build --abort-on-container-failure
```

Reports are written to `demo/out/report-before.html` and `report-after.html`.

## Encrypt your own data

```bash
rewrap keygen                                   # hybrid X25519 + ML-KEM-768 key
rewrap encrypt -p pq-hybrid-25y -o db.dump.rwp db.dump
rewrap inspect db.dump.rwp                      # policy and algorithms, no key needed
rewrap decrypt -o db.dump db.dump.rwp
```

The keyring lives at `~/.rewrap/keyring.json` (or `$REWRAP_KEYRING`).
