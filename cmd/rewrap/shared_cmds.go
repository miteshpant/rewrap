//go:build !rewrap_finder && !rewrap_agentwatch

package main

// Read-only commands every binary has.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/rwp"
	"github.com/miteshpant/rewrap/pkg/sig"
	"github.com/miteshpant/rewrap/pkg/sources"
)

func init() {
	register("inspect", cmdInspect)
	register("verify", cmdVerify)
	register("policies", cmdPolicies)
	register("pqcheck", cmdPQCheck)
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
	// Lower-case keys, like the rest of the output and the RWP header
	// itself (TR-15).
	type rcpt struct {
		Type              string `json:"type"`
		KID               string `json:"kid"`
		QuantumVulnerable bool   `json:"quantum_vulnerable"`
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
	timeout := fs.Duration("timeout", netscan.DefaultTimeout, "per-connection timeout")
	sni := fs.String("sni", "", "server name to send (for testing a virtual host by IP address); a target's own ?sni= wins")
	sourceList := fs.String("sources", "", "also test every TLS endpoint in a source list (from rewrap-finder discover), such as the load balancers, gateways and Ingress hosts found in cloud inventory")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *sourceList != "" {
		l, err := sources.ReadFile(*sourceList)
		if err != nil {
			return err
		}
		other := 0
		for _, s := range l.Sources {
			if s.Type == sources.TypeTLS {
				pos = append(pos, s.Location)
			} else {
				other++
			}
		}
		if other > 0 {
			fmt.Fprintf(e.stderr, "rewrap: %s: %d non-TLS source(s) left out (pqcheck tests TLS endpoints)\n", *sourceList, other)
		}
		if len(pos) == 0 {
			return exitError{exitUsage, *sourceList + ": no TLS endpoints in this source list"}
		}
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "pqcheck needs one or more tls://host[:port] targets, or --sources with a source list"}
	}
	if *timeout <= 0 {
		return exitError{exitUsage, "--timeout must be positive"}
	}
	netscan.Timeout = *timeout
	var results []netscan.CompatResult
	broken, unreachable := 0, 0
	for _, p := range pos {
		t, err := netscan.ParseTarget(netscan.WithSNI(p, *sni))
		if err != nil {
			return fmt.Errorf("%s", netscan.RedactError(p, err))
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
	requireAnchors := fs.Bool("require-anchors", false, "fail unless every anchored signature is found next to the signature and checked")
	integrityOnly := fs.Bool("integrity-only", false, "with --embedded-key and no --signer: exit 0 when the document matches the embedded key's signature, as a check for accidental corruption (the signer is not authenticated)")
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
	kr, err := openKeyring(*c.keyring)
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
		return fmt.Errorf("signer %s is not in the keyring (import its public key with `rewrap keys import <file>`, or pass --embedded-key with --signer <key ID>)", env.KID)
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
	if res.AnchorsUnchecked > 0 {
		// Said apart from the result line, so it is not missed (REM-12).
		var missing []string
		for _, a := range env.Anchors {
			if _, ok := anchors[a.Name]; !ok {
				missing = append(missing, a.Name)
			}
		}
		if *requireAnchors {
			return exitError{exitErr, fmt.Sprintf("NOT VERIFIED: anchored signature(s) not found next to %s: %s (--require-anchors)", pos[0], strings.Join(missing, ", "))}
		}
		fmt.Fprintf(e.stderr, "warning: anchored signature(s) not found next to %s, so not checked: %s (--require-anchors makes this an error)\n", pos[0], strings.Join(missing, ", "))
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
		if !*integrityOnly {
			// Exit 0 read as "verified" to scripts (REM-7).
			return exitError{exitErr, "NOT VERIFIED: the signer is not authenticated (import the signer's public key, or pass --signer <key ID>; pass --integrity-only to accept a corruption check)"}
		}
		return nil
	}
	fmt.Fprintf(e.stdout, "valid: %s signed %s by %s (%s, %s); %d anchor(s) checked, %d not found; trusted via %s\n",
		docPath, res.Signed, res.KID, res.Alg, kind, res.AnchorsChecked, res.AnchorsUnchecked, trust)
	return nil
}

// openKeyring opens a keyring and warns when other users can read it:
// its private keys are stored in the clear.
func openKeyring(path string) (*keyring.Keyring, error) {
	if path == "" {
		path = keyring.DefaultPath()
	}
	kr, err := keyring.Open(path)
	if err == nil && kr.Loose {
		fmt.Fprintf(os.Stderr, "warning: %s can be read by other users; its private keys are not protected (chmod 600 %s)\n", path, path)
	}
	return kr, err
}
