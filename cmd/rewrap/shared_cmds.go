package main

// Read-only commands every binary has.

import (
	"crypto/fips140"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/miteshpant/rewrap"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/rwp"
	"github.com/miteshpant/rewrap/pkg/sig"
)

func init() {
	register("version", cmdVersion)
	register("inspect", cmdInspect)
	register("verify", cmdVerify)
	register("policies", cmdPolicies)
	register("pqcheck", cmdPQCheck)
}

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

func cmdPolicies(e *env, args []string) error {
	fs := newFlags(e, "policies")
	c := addCommon(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	ps, err := c.policySet()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKEM\tSECRECY\tSTATUS\tDESCRIPTION")
	for _, n := range ps.Names() {
		p, _ := ps.Get(n)
		status := "active"
		if p.Deprecated {
			status = "deprecated"
		}
		if n == ps.Default {
			status += " (default)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%dy\t%s\t%s\n", p.Name, p.KEM, p.SecrecyYears, status, p.Description)
	}
	return tw.Flush()
}

func cmdInspect(e *env, args []string) error {
	fs := newFlags(e, "inspect")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	in, err := openIn(e, pos)
	if err != nil {
		return err
	}
	defer in.Close()
	h, err := rwp.ReadHeader(in)
	if err != nil {
		return err
	}
	type rcpt struct {
		Type, KID         string
		QuantumVulnerable bool `json:"quantum_vulnerable"`
	}
	view := struct {
		Version    int               `json:"version"`
		Policy     string            `json:"policy"`
		AEAD       string            `json:"aead"`
		ChunkSize  int               `json:"chunk_size"`
		Created    string            `json:"created,omitempty"`
		Recipients []rcpt            `json:"recipients"`
		Meta       map[string]string `json:"meta,omitempty"`
	}{h.Version, h.Policy, h.AEAD, h.ChunkSize, h.Created, nil, h.Meta}
	for _, r := range h.Recipients {
		view.Recipients = append(view.Recipients, rcpt{r.Type, r.KID, algo.Classify(r.Type).QuantumVulnerable})
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(view)
}

func cmdPQCheck(e *env, args []string) error {
	fs := newFlags(e, "pqcheck")
	jsonOut := fs.Bool("json", false, "print results as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "pqcheck needs one or more tls://host[:port] targets"}
	}
	var results []netscan.CompatResult
	broken, unreachable := 0, 0
	for _, p := range pos {
		t, err := netscan.ParseTarget(p)
		if err != nil {
			return err
		}
		if t.Scheme != "tls" {
			return exitError{exitUsage, p + ": pqcheck tests TLS endpoints (tls://host[:port])"}
		}
		r := netscan.Compat(e.ctx, t)
		results = append(results, r)
		switch r.Verdict {
		case netscan.CompatBroken:
			broken++
		case netscan.CompatUnreachable:
			unreachable++
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		enc.Encode(results)
	} else {
		for _, r := range results {
			fmt.Fprintf(e.stdout, "%-11s %s\n", r.Verdict, r.Target)
			for _, l := range wrapText(r.Summary, 88) {
				fmt.Fprintf(e.stdout, "            %s\n", l)
			}
		}
	}
	switch {
	case broken > 0:
		return exitError{exitGate, fmt.Sprintf("%d path(s) break on post-quantum handshakes (exit %d)", broken, exitGate)}
	case unreachable > 0:
		return exitError{exitErr, fmt.Sprintf("%d target(s) unreachable", unreachable)}
	}
	return nil
}

// wrapText splits text into lines of at most width characters at spaces.
func wrapText(s string, width int) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(s) {
		if line != "" && len(line)+1+len(w) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

func cmdVerify(e *env, args []string) error {
	fs := newFlags(e, "verify")
	c := addCommon(fs)
	embedded := fs.Bool("embedded-key", false, "verify with the public key inside the signature when the signer is not in the keyring: without --signer this detects accidental corruption only, since anyone can re-sign a changed document with a new key")
	signer := fs.String("signer", "", "the signer's key ID (rk_…), learned from the signer out of band: the signature must be by this key; with --embedded-key the embedded key is trusted only if it has this ID")
	requirePQ := fs.Bool("require-pq", false, "fail unless the signature is post-quantum (reject classical-only algorithms such as Ed25519)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return exitError{exitUsage, "verify needs <file.rws> [file]"}
	}
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	env, err := sig.ParseEnvelope(raw)
	if err != nil {
		return err
	}
	docPath := strings.TrimSuffix(pos[0], ".rws")
	if len(pos) == 2 {
		docPath = pos[1]
	}
	kr, err := keyring.Open(*c.keyring)
	if err != nil {
		return err
	}
	if *signer != "" && env.KID != *signer {
		return exitError{exitErr, fmt.Sprintf("INVALID: signed by key %s, not %s (--signer)", env.KID, *signer)}
	}
	// An embedded public key proves only that the document matches some
	// key's signature: anyone can change a document and sign it again with
	// a new key. It authenticates the signer only when its ID is one the
	// person verifying named (QA MIG-15).
	pub, trust, authenticated := []byte(nil), "keyring", true
	if k, ok := kr.Get(env.KID); ok {
		if k.Scheme != env.Alg {
			return exitError{exitErr, fmt.Sprintf("INVALID: the signature says %s but key %s has scheme %s", env.Alg, k.KID, k.Scheme)}
		}
		pub = k.Public
	} else if *embedded && len(env.Public) > 0 {
		pub = env.Public
		if *signer != "" {
			if got := keyring.KIDFor(env.Alg, env.Public); got != *signer {
				return exitError{exitErr, fmt.Sprintf("INVALID: the embedded key is %s, not %s (--signer)", got, *signer)}
			}
			trust = "embedded key with the ID named by --signer"
		} else {
			authenticated = false
		}
	} else {
		return fmt.Errorf("signer %s is not in the keyring (import its public key, or pass --embedded-key with --signer <key ID>)", env.KID)
	}
	doc, err := os.Open(docPath)
	if err != nil {
		return err
	}
	defer doc.Close()
	anchors := map[string][]byte{}
	for _, a := range env.Anchors {
		// Anchors live next to the envelope. A name that leaves that folder
		// ("../..", an absolute path) is not read, so a crafted envelope
		// cannot probe the hashes of other local files.
		if !filepath.IsLocal(a.Name) {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(pos[0]), a.Name)); err == nil {
			anchors[a.Name] = b
		}
	}
	res, err := env.Verify(doc, pub, anchors)
	if err != nil {
		return err
	}
	if !res.Valid {
		return exitError{exitErr, "INVALID: " + res.Reason}
	}
	kind := "post-quantum"
	if !res.PostQuantum {
		if *requirePQ {
			return exitError{exitErr, fmt.Sprintf("INVALID: %s is a classical signature, not quantum-safe (--require-pq)", res.Alg)}
		}
		kind = "classical, not quantum-safe: a quantum attacker could forge it"
	}
	if !authenticated {
		fmt.Fprintf(e.stdout, "unauthenticated: %s matches its signature by the key embedded in it (%s, %s, %s); %d anchor(s) checked, %d not found. "+
			"The signer is NOT authenticated: anyone can change the document and sign it again with a new key, so this detects accidental corruption only. "+
			"To check who signed, import the signer's public key or pass --signer with the key ID the signer gave you\n",
			docPath, res.KID, res.Alg, kind, res.AnchorsChecked, res.AnchorsUnchecked)
		if *requirePQ {
			return exitError{exitErr, "NOT VERIFIED: --require-pq needs a signer you trust; the embedded key is not authenticated (import the signer's public key, or pass --signer <key ID>)"}
		}
		return nil
	}
	fmt.Fprintf(e.stdout, "valid: %s signed %s by %s (%s, %s); %d anchor(s) checked, %d not found; trusted via %s\n",
		docPath, res.Signed, res.KID, res.Alg, kind, res.AnchorsChecked, res.AnchorsUnchecked, trust)
	return nil
}
