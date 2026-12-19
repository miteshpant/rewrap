package main

// version is in every binary.

import (
	"crypto/fips140"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/miteshpant/rewrap"
)

func init() { register("version", cmdVersion) }

func cmdVersion(e *env, args []string) error {
	fs := newFlags(e, "version")
	verify := fs.Bool("verify", false, "print this binary's SHA-256 and how to verify it against the signed release")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "rewrap %s\n", rewrap.Version)
	mode := "off"
	if fips140.Enabled() {
		mode = "on (Go Cryptographic Module " + fips140.Version() + ")"
		if !strings.HasPrefix(fips140.Version(), "v") {
			// Built without GOFIPS140: the module is the toolchain's own
			// source, not a validated snapshot (QA CRYPTO-4).
			mode += "; not a validated module version: build with `make fips` (GOFIPS140=v1.0.0)"
		}
		if fips140.Enforced() {
			mode += "; strict mode (fips140=only) is not supported: RWP encryption and decryption are refused"
		}
	}
	fmt.Fprintf(e.stdout, "FIPS 140-3 mode: %s\n", mode)
	if *verify {
		return printVerify(e)
	}
	return nil
}

// printVerify explains how to check this binary. It cannot prove its own
// integrity (a tampered binary could print anything), so it hands the user
// commands to run with independent tools.
func printVerify(e *env) error {
	sum := "unknown"
	if exe, err := os.Executable(); err == nil {
		if f, err := os.Open(exe); err == nil {
			h := sha256.New()
			if _, err := io.Copy(h, f); err == nil {
				sum = hex.EncodeToString(h.Sum(nil))
			}
			f.Close()
		}
	}
	ver := strings.TrimPrefix(rewrap.Version, "v")
	tag := "v" + ver
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	archive := fmt.Sprintf("rewrap_%s_%s_%s.%s", ver, runtime.GOOS, runtime.GOARCH, ext)
	if strings.Contains(ver, "-dev") {
		fmt.Fprintf(e.stdout, "\nThis is a development build: no release %s exists, so the commands below\nonly show what to run for a released version.\n", tag)
	}
	const wf = "miteshpant/rewrap/.github/workflows/release.yml"
	fmt.Fprintf(e.stdout, `
This binary's SHA-256: %[1]s
A binary cannot vouch for itself: check it with independent tools.

1. Build provenance (GitHub CLI): the archive was built by this repository's
   release workflow from the tag %[2]s.
     gh attestation verify %[3]s --repo miteshpant/rewrap \
       --signer-workflow %[4]s --source-ref refs/tags/%[2]s

2. Signed checksums (Sigstore cosign), bound to the release workflow at %[2]s:
     cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
       --certificate-identity https://github.com/%[4]s@refs/tags/%[2]s \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com
     sha256sum --check --ignore-missing SHA256SUMS

3. Reproduce the build from source (same commit, same Go version):
     git clone https://github.com/miteshpant/rewrap && cd rewrap && git checkout %[2]s
     ./scripts/repro-check.sh %[2]s
   Compare with BINARIES-SHA256SUMS from the release.

Details: https://miteshpant.github.io/rewrap/verify/
`, sum, tag, archive, wf)
	return nil
}
