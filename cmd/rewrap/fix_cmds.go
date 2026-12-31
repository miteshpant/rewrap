//go:build !rewrap_scanner && !rewrap_finder && !rewrap_agentwatch

package main

// Commands that need keys or change things: in rewrap and rewrap-remediator.

import (
	"bufio"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"filippo.io/age"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/miteshpant/rewrap"

	"github.com/miteshpant/rewrap/pkg/agex"
	"github.com/miteshpant/rewrap/pkg/certlife"
	"github.com/miteshpant/rewrap/pkg/cmsx"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/kms"
	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/pgp"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/remediate"
	"github.com/miteshpant/rewrap/pkg/sig"
	"github.com/miteshpant/rewrap/pkg/store"
)

func init() {
	register("keygen", cmdKeygen)
	register("keys", cmdKeys)
	register("encrypt", cmdEncrypt)
	register("decrypt", cmdDecrypt)
	register("plan", cmdPlan)
	register("migrate", cmdMigrate)
	register("remediate", cmdRemediate)
	register("sign", cmdSign)
	register("pgp", cmdPGP)
	register("age", cmdAge)
	register("cms", cmdCMS)
	register("cert", cmdCert)
}

func (c common) client() (*rewrap.Client, error) {
	kr, err := openKeyring(*c.keyring)
	if err != nil {
		return nil, err
	}
	ps, err := c.policySet()
	if err != nil {
		return nil, err
	}
	cl := rewrap.New(kr, ps)
	if *c.kms != "" {
		provs, err := kms.LoadConfig(*c.kms)
		if err != nil {
			return nil, err
		}
		kms.Register(cl, provs)
	}
	return cl, nil
}

// ---------------------------------------------------------------- commands

func cmdKeygen(e *env, args []string) error {
	fs := newFlags(e, "keygen")
	c := addCommon(fs)
	scheme := fs.String("scheme", kem.NameHybrid, "key scheme. Encryption: X25519MLKEM768 (pq-hybrid policies), P256MLKEM768 (pq-fips), MLKEM1024 (cnsa2), X25519 (legacy, quantum-vulnerable). Signing: Ed25519MLDSA65, Ed25519 (legacy, quantum-vulnerable)")
	label := fs.String("label", "", "human-readable label")
	rotate := fs.Bool("rotate", false, "retire current active keys of this scheme")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	kr, err := openKeyring(*c.keyring)
	if err != nil {
		return err
	}
	var k keyring.Key
	if *rotate {
		k, err = kr.Rotate(*scheme, *label)
	} else {
		k, err = kr.Generate(*scheme, *label)
	}
	if err != nil {
		return err
	}
	if err := kr.Save(); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "%s  %s  (saved to %s)\n", k.KID, k.Scheme, kr.Path())
	return nil
}

func cmdKeys(e *env, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "export":
			return keysExport(e, args[1:])
		case "import":
			return keysImport(e, args[1:])
		}
	}
	fs := newFlags(e, "keys")
	c := addCommon(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	kr, err := openKeyring(*c.keyring)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KID\tSCHEME\tSTATUS\tPRIVATE\tCREATED\tLABEL")
	for _, k := range kr.Keys() {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\n", k.KID, k.Scheme, k.Status, len(k.Private) > 0, k.Created, k.Label)
	}
	return tw.Flush()
}

// keysExport prints a key's public part, to share with someone who
// encrypts to it or verifies its signatures (REM-11).
func keysExport(e *env, args []string) error {
	fs := newFlags(e, "keys export")
	c := addCommon(fs)
	out := fs.String("o", "", "output file, which must not exist (default stdout); never holds the private key")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "usage: rewrap keys export <key ID> [-o file]"}
	}
	kr, err := openKeyring(*c.keyring)
	if err != nil {
		return err
	}
	b, err := kr.ExportPublic(pos[0])
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if *out == "" {
		_, err = e.stdout.Write(b)
		return err
	}
	if err := writeKeyFile(*out, b, 0o644, false); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Wrote the public key of %s to %s\n", pos[0], *out)
	return nil
}

// keysImport adds a public key exported by `rewrap keys export`. The key
// ID must match the public key, so a file cannot pass off its key under
// someone else's ID.
func keysImport(e *env, args []string) error {
	fs := newFlags(e, "keys import")
	c := addCommon(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "usage: rewrap keys import <public key file>"}
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	var probe struct {
		Private []byte `json:"private"`
	}
	if json.Unmarshal(b, &probe) == nil && len(probe.Private) > 0 {
		return exitError{exitUsage, pos[0] + " holds a private key: import only public keys (rewrap keys export writes one)"}
	}
	kr, err := openKeyring(*c.keyring)
	if err != nil {
		return err
	}
	k, err := kr.ImportPublic(b)
	if err != nil {
		return err
	}
	if err := kr.Save(); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Imported public key %s (%s) into %s\n", k.KID, k.Scheme, kr.Path())
	return nil
}

// openOut returns the output writer and a commit function that makes the
// output visible only after success (files are written atomically).

func cmdEncrypt(e *env, args []string) error {
	fs := newFlags(e, "encrypt")
	c := addCommon(fs)
	pol := fs.String("p", "", "policy (default: the default policy)")
	out := fs.String("o", "", "output file (default stdout)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	cl, err := c.client()
	if err != nil {
		return err
	}
	name := *pol
	if name == "" {
		name = cl.Policies.Default
	}
	// The spec says new data SHOULD NOT use classical-only recipients; the
	// file is written as asked, with a warning (QA CRYPTO-10).
	if p, ok := cl.Policies.Get(name); ok && (p.Deprecated || !p.PostQuantum()) {
		fmt.Fprintf(e.stderr, "warning: policy %q is not post-quantum: a quantum computer could decrypt this file. Use a post-quantum policy such as pq-hybrid for new data.\n", p.Name)
	}
	in, err := openIn(e, pos)
	if err != nil {
		return err
	}
	defer in.Close()
	w, commit, err := openOut(e, *out)
	if err != nil {
		return err
	}
	err = cl.EncryptStream(w, in, *pol, nil)
	if cerr := commit(err == nil); err == nil {
		err = cerr
	}
	if err == nil && *out != "" && *out != "-" {
		// TR-14: say what was written (only to a file: stdout is the data).
		src := "standard input"
		if len(pos) > 0 && pos[0] != "-" {
			src = pos[0]
		}
		fmt.Fprintf(e.stderr, "Encrypted %s to %s with policy %q.\n", src, *out, name)
	}
	return err
}

func cmdDecrypt(e *env, args []string) error {
	fs := newFlags(e, "decrypt")
	c := addCommon(fs)
	out := fs.String("o", "", "output file, written only if the whole file decrypts (default stdout, which streams: on a damaged file the chunks verified so far are written before the error, so check the exit code)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	cl, err := c.client()
	if err != nil {
		return err
	}
	in, err := openIn(e, pos)
	if err != nil {
		return err
	}
	defer in.Close()
	w, commit, err := openOut(e, *out)
	if err != nil {
		return err
	}
	_, err = cl.DecryptStream(w, in)
	if cerr := commit(err == nil); err == nil {
		err = cerr
	}
	return err
}

func cmdRemediate(e *env, args []string) error {
	fs := newFlags(e, "remediate")
	jsonOut := fs.Bool("json", false, "print as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		if *jsonOut {
			return json.NewEncoder(e.stdout).Encode(remediate.Platforms())
		}
		fmt.Fprintln(e.stdout, "Enable hybrid post-quantum key exchange (X25519MLKEM768). Platforms:")
		for _, p := range remediate.Platforms() {
			fmt.Fprintf(e.stdout, "  %-14s %s\n", p.ID, p.Name)
		}
		fmt.Fprintf(e.stdout, "\nRun '%s remediate <platform>' for the configuration.\n", progName)
		return nil
	}
	p, ok := remediate.Get(pos[0])
	if !ok {
		return exitError{exitUsage, "unknown platform " + pos[0] + " (run '" + progName + " remediate' for the list)"}
	}
	if *jsonOut {
		return json.NewEncoder(e.stdout).Encode(p)
	}
	fmt.Fprintf(e.stdout, "%s\n\nRequires: %s\n\n%s\n", p.Name, p.Requires, p.Config)
	if p.Notes != "" {
		fmt.Fprintf(e.stdout, "\n%s\n", strings.Join(wrapText(p.Notes, 100), "\n"))
	}
	fmt.Fprintf(e.stdout, "\nVerify:\n%s\n", hint(p.Verify))
	return nil
}

func loadPGPKeys(paths []string, passphrase string) (openpgp.EntityList, error) {
	var all openpgp.EntityList
	for _, p := range paths {
		el, err := pgp.ReadKeyRingFile(p, passphrase)
		if err != nil {
			return nil, err
		}
		all = append(all, el...)
	}
	return all, nil
}

func cmdPlan(e *env, args []string) error {
	return migrateCmd(e, "plan", args, true)
}

func cmdMigrate(e *env, args []string) error {
	return migrateCmd(e, "migrate", args, false)
}

func migrateCmd(e *env, name string, args []string, forceDry bool) error {
	fs := newFlags(e, name)
	c := addCommon(fs)
	pol := fs.String("policy", "", "target policy (default: the default policy)")
	dry := fs.Bool("dry-run", false, "plan only, change nothing")
	var pgpKeys, pgpRecipients multiFlag
	fs.Var(&pgpKeys, "pgp-key", "OpenPGP private key file (repeatable): current keys to decrypt, and new keys to verify upgrades")
	fs.Var(&pgpRecipients, "pgp-recipient", "post-quantum OpenPGP public key to upgrade messages to (repeatable; openpgp policies)")
	var ageIDs, ageRecipients multiFlag
	fs.Var(&ageIDs, "age-identity", "age identity file (repeatable): current identities to decrypt, and the new one to verify upgrades")
	fs.Var(&ageRecipients, "age-recipient", "post-quantum age recipient (age1pq1…) or a file of them (repeatable; age policies)")
	var cmsKeys, cmsRecipients multiFlag
	fs.Var(&cmsKeys, "cms-key", "PEM private key file (repeatable; cms policies): current RSA or EC keys to decrypt, and the new ML-KEM key to verify")
	fs.Var(&cmsRecipients, "cms-recipient", "ML-KEM public key or certificate, PEM (repeatable; cms policies)")
	cmsAuthAttrs := fs.Bool("cms-auth-attrs", false, "cms policies: authenticate the content type of signed or other non-data content (RFC 5083 authAttrs); OpenSSL cannot read such messages")
	zipPassFile := fs.String("zip-password-file", "", "file holding the archives' current password (zip policies; or set REWRAP_ZIP_PASSWORD)")
	zipNewPassFile := fs.String("zip-new-password-file", "", "file holding a new password for the upgraded archives (zip policies; default: keep the current one)")
	journal := fs.String("journal", "", "progress journal (JSONL) used to resume interrupted runs")
	replace := fs.Bool("replace-original", false, "delete imported originals after a verified write")
	fewer := fs.Bool("allow-fewer-recipients", false, "let an upgrade encrypt to fewer recipients than the original (off: such files are refused)")
	headerOnly := fs.Bool("header-only", false, "RWP: rewrite only the header (fast; the data key stays the same, so older copies of each file stay exposed once the old key is broken). Default: re-encrypt with a fresh data key")
	keep := fs.Bool("keep-original", false, "openpgp, age, cms and zip policies: write the upgraded copy next to the original (name.pq.gpg) instead of replacing it")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	jsonOut := fs.Bool("json", false, "print the migration report as JSON")
	workers := fs.Int("workers", 4, "concurrent objects")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, name + " needs exactly one location"}
	}
	cl, err := c.client()
	if err != nil {
		return err
	}
	keys, err := loadPGPKeys(pgpKeys, os.Getenv("REWRAP_PGP_PASSPHRASE"))
	if err != nil {
		return err
	}
	recipients, err := loadPGPKeys(pgpRecipients, "")
	if err != nil {
		return err
	}
	var ageIdentities []age.Identity
	for _, p := range ageIDs {
		ids, err := agex.ParseIdentitiesFile(p)
		if err != nil {
			return err
		}
		ageIdentities = append(ageIdentities, ids...)
	}
	var ageRcpts []age.Recipient
	for _, s := range ageRecipients {
		rs, err := agex.ParseRecipient(s)
		if err != nil {
			return err
		}
		ageRcpts = append(ageRcpts, rs...)
	}
	var cmsPrivate []any
	for _, p := range cmsKeys {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		ks, err := cmsx.ParsePrivateKeys(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		cmsPrivate = append(cmsPrivate, ks...)
	}
	var cmsRcpts []cmsx.Recipient
	for _, p := range cmsRecipients {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rs, err := cmsx.ParseRecipients(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		cmsRcpts = append(cmsRcpts, rs...)
	}
	zipPass, err := readSecretFile(*zipPassFile, "REWRAP_ZIP_PASSWORD")
	if err != nil {
		return err
	}
	zipNewPass, err := readSecretFile(*zipNewPassFile, "")
	if err != nil {
		return err
	}
	st, err := store.Open(e.ctx, pos[0])
	if err != nil {
		return err
	}
	dryRun := forceDry || *dry
	pq, format := true, policy.FormatRWP
	if p, ok := cl.Policies.Get(policyName(cl, *pol)); ok {
		pq, format = p.PostQuantum(), p.EffectiveFormat()
	}
	if *keep && *replace {
		return exitError{exitUsage, "--keep-original and --replace-original contradict each other: choose one"}
	}
	if *keep && format == policy.FormatRWP {
		// It used to be ignored, and RWP files were replaced (REM-6).
		return exitError{exitUsage, fmt.Sprintf("--keep-original applies to openpgp, age, cms and zip policies; policy %q upgrades RWP files, which are always replaced in place after verification (copy the folder first to keep the originals)", policyName(cl, *pol))}
	}
	if !dryRun && !*yes {
		if !pq {
			// Not an upgrade: say so before asking (REM-3).
			fmt.Fprintf(e.stderr, "Policy %q is NOT post-quantum: a quantum computer could decrypt files migrated to it (files that are already post-quantum are left as they are).\n", policyName(cl, *pol))
		}
		if !*keep && (format == policy.FormatOpenPGP || format == policy.FormatAge || format == policy.FormatCMS) {
			// REM-5: the new files need post-quantum-capable readers.
			fmt.Fprintf(e.stderr, "Files are replaced in place: only software with post-quantum support for this format can open the new copies (Rewrap opens them only to migrate them, and has no command to decrypt them for you). Pass --keep-original to keep the originals.\n")
		}
		verb := "Upgrade"
		if !pq {
			verb = "Migrate"
		}
		fmt.Fprintf(e.stderr, "%s cryptography in %s to policy %q? Each file is verified before it is replaced. [y/N] ", verb, st.URL(""), policyName(cl, *pol))
		line, _ := bufio.NewReader(e.stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return exitError{exitErr, "aborted"}
		}
	}
	rep, err := migrate.Run(e.ctx, st, cl, migrate.Options{
		Target: *pol, DryRun: dryRun, PGPKeys: keys, PGPRecipients: recipients, KeepOriginal: *keep, HeaderOnly: *headerOnly, AgeIdentities: ageIdentities, AgeRecipients: ageRcpts, Journal: *journal,
		CMSKeys: cmsPrivate, CMSRecipients: cmsRcpts, CMSAuthAttrs: *cmsAuthAttrs, ZipPassword: zipPass, ZipNewPassword: zipNewPass,
		ReplaceOriginal: *replace, Workers: *workers, AllowFewerRecipients: *fewer,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tACTION\tLOCATION\tNOTE")
	for _, it := range rep.Items {
		note := it.Reason
		if it.Output != "" && it.Output != it.Location {
			// Keep the reason: it can be a warning (signature dropped,
			// original kept, recipients added) that must not be hidden.
			note = strings.TrimSuffix("-> "+it.Output+"; "+it.Reason, "; ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.Status, it.Action, it.Location, note)
	}
	tw.Flush()
	fmt.Fprintf(e.stdout, "\nTarget policy %q: %d done, %d planned, %d skipped, %d failed\n", rep.Target,
		rep.Counts[migrate.StatusDone], rep.Counts[migrate.StatusPlanned], rep.Counts[migrate.StatusSkipped], rep.Counts[migrate.StatusFailed])
	for _, w := range rep.Warnings {
		fmt.Fprintf(e.stderr, "warning: %s\n", w)
	}
	if n := rep.Counts[migrate.StatusFailed]; n > 0 {
		if dryRun {
			return exitError{exitErr, fmt.Sprintf("%d objects would fail (see the notes above); nothing was changed", n)}
		}
		return exitError{exitErr, fmt.Sprintf("%d objects failed (originals left untouched)", n)}
	}
	return nil
}

func policyName(c *rewrap.Client, p string) string {
	if p == "" {
		return c.Policies.Default
	}
	return p
}

func cmdSign(e *env, args []string) error {
	fs := newFlags(e, "sign")
	c := addCommon(fs)
	kid := fs.String("key", "", "signing key id (default: the active Ed25519MLDSA65 key)")
	out := fs.String("o", "", "signature file (default <file>.rws)")
	var anchors multiFlag
	fs.Var(&anchors, "anchor", "existing signature or timestamp to countersign (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "sign needs one file"}
	}
	kr, err := openKeyring(*c.keyring)
	if err != nil {
		return err
	}
	var k keyring.Key
	if *kid != "" {
		var ok bool
		if k, ok = kr.Get(*kid); !ok || !keyring.IsSigning(k.Scheme) || len(k.Private) == 0 {
			return fmt.Errorf("%s is not a signing key with a private part", *kid)
		}
	} else if k, err = kr.ActiveSigner(sig.NameHybrid); err != nil {
		return fmt.Errorf("%w (run `rewrap keygen --scheme %s`)", err, sig.NameHybrid)
	}
	scheme, _ := sig.Lookup(k.Scheme)
	dst := *out
	if dst == "" {
		dst = pos[0] + ".rws"
	}
	// The signature must not replace the document or an anchor (REM-12).
	if sameFile(dst, pos[0]) {
		return exitError{exitUsage, "-o names the document itself: the signature would replace it"}
	}
	var as []sig.Anchor
	names := map[string]string{}
	for _, a := range anchors {
		if sameFile(dst, a) {
			return exitError{exitUsage, "-o names the anchor " + a + ": the signature would replace it"}
		}
		// verify finds an anchor by its name next to the signature: two
		// with one name could never both be found (REM-12).
		if prev, dup := names[filepath.Base(a)]; dup {
			return exitError{exitUsage, fmt.Sprintf("anchors %s and %s have the same name %s: verify looks for anchors by name next to the signature, so rename one", prev, a, filepath.Base(a))}
		}
		names[filepath.Base(a)] = a
		b, err := os.ReadFile(a)
		if err != nil {
			return err
		}
		as = append(as, sig.NewAnchor(filepath.Base(a), b))
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	env, err := sig.SignDocument(sig.SignRequest{Scheme: scheme, KID: k.KID, Private: k.Private, Public: k.Public,
		Name: filepath.Base(pos[0]), Document: f, Anchors: as})
	if err != nil {
		return err
	}
	raw, err := env.Marshal()
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Signed %s with %s (%s), %d anchor(s): %s\n", pos[0], k.KID, k.Scheme, len(as), dst)
	return nil
}

func cmdPGP(e *env, args []string) error {
	if len(args) == 0 || args[0] != "keygen" {
		return exitError{exitUsage, "usage: rewrap pgp keygen --name N --email E -o private.asc --public public.asc"}
	}
	fs := newFlags(e, "pgp keygen")
	name := fs.String("name", "", "user ID name")
	email := fs.String("email", "", "user ID email")
	out := fs.String("o", "", "private key file (written with mode 0600)")
	pubOut := fs.String("public", "", "public key file to share with senders and migrations")
	force := fs.Bool("force", false, "replace existing key files (the old private key is lost, and so is everything only it can open)")
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *email == "" || *out == "" || *pubOut == "" {
		return exitError{exitUsage, "pgp keygen needs --email, -o and --public"}
	}
	if err := distinctKeyFiles(*out, *pubOut); err != nil {
		return err
	}
	k, err := pgp.GenerateKey(*name, *email)
	if err != nil {
		return err
	}
	if err := writeKeyFile(*out, k.PrivateArmored, 0o600, *force); err != nil {
		return err
	}
	if err := writeKeyFile(*pubOut, k.PublicArmored, 0o644, *force); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Created post-quantum OpenPGP key %s\n  signing:    ML-DSA-65 + Ed25519 (v6 key)\n  encryption: ML-KEM-768 + X25519\nPrivate key: %s (keep it safe; it is not passphrase-protected)\nPublic key:  %s\n\nReaders need OpenPGP software with post-quantum support to open messages encrypted to this key.\n",
		k.Fingerprint, *out, *pubOut)
	return nil
}

func cmdCert(e *env, args []string) error {
	if len(args) == 0 {
		return exitError{exitUsage, "usage: rewrap cert renew | acm-request | k8s-renew (see rewrap help)"}
	}
	switch args[0] {
	case "renew":
		return certRenew(e, args[1:])
	case "acm-request":
		return certACMRequest(e, args[1:])
	case "k8s-renew":
		return certK8sRenew(e, args[1:])
	}
	return exitError{exitUsage, "unknown cert command " + args[0] + ": renew, acm-request or k8s-renew"}
}

func certRenew(e *env, args []string) error {
	fs := newFlags(e, "cert renew")
	certFile := fs.String("cert", "", "the certificate in use (PEM): its names are reissued, and it is replaced (a backup is kept)")
	keyFile := fs.String("key", "", "its private key file, replaced by the new key (a backup is kept)")
	var domains multiFlag
	fs.Var(&domains, "domain", "domain name to include (repeatable; default: the names in --cert)")
	dir := fs.String("acme-directory", certlife.LetsEncrypt, "ACME directory URL: Let's Encrypt by default, or a private CA (step-ca, Pebble)")
	caFile := fs.String("acme-ca", "", "PEM roots to trust for a private ACME server's own TLS certificate")
	email := fs.String("email", "", "contact for the ACME account")
	account := fs.String("account-key", "", "ACME account key file (created if missing; default: in the user config folder)")
	eabKID := fs.String("eab-kid", "", "external account binding key ID, for CAs that require one")
	eabFile := fs.String("eab-hmac-file", "", "file holding the external account binding HMAC key")
	listen := fs.String("http-listen", "", "answer HTTP-01 challenges by listening here (for example :80)")
	webroot := fs.String("webroot", "", "answer HTTP-01 challenges by writing files under this web server root")
	keyType := fs.String("key-type", "ecdsa-p256", "new key: "+strings.Join(certlife.KeyTypes, ", "))
	acmArn := fs.String("acm-arn", "", "also re-import the new certificate into this imported AWS Certificate Manager certificate")
	region := fs.String("region", "", "AWS region of --acm-arn (default: from the ARN)")
	timeout := fs.Duration("timeout", 5*time.Minute, "give up after")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	names := []string(domains)
	var old *x509.Certificate
	if *certFile != "" {
		c, err := certlife.ReadCertificate(*certFile)
		if err != nil {
			return fmt.Errorf("--cert: %w", err)
		}
		old = c
		if len(names) == 0 {
			names = certlife.Names(c)
		}
	}
	if len(names) == 0 {
		return exitError{exitUsage, "cert renew needs --cert or --domain"}
	}
	if (*certFile == "") != (*keyFile == "") {
		return exitError{exitUsage, "--cert and --key go together: the new certificate and key replace both"}
	}
	if *account == "" {
		cfgDir, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		h := sha256.Sum256([]byte(*dir))
		*account = filepath.Join(cfgDir, "rewrap", "acme", hex.EncodeToString(h[:8])+".key")
	}
	o := certlife.ACMEOptions{Directory: *dir, Email: *email, AccountKey: *account, Domains: names, KeyType: *keyType,
		HTTPListen: *listen, Webroot: *webroot, Timeout: *timeout, EABKeyID: *eabKID}
	if *caFile != "" {
		b, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		o.CABundle = b
	}
	if *eabFile != "" {
		b, err := os.ReadFile(*eabFile)
		if err != nil {
			return err
		}
		if o.EABHMAC, err = certlife.DecodeHMAC(string(b)); err != nil {
			return fmt.Errorf("--eab-hmac-file: %w", err)
		}
	}
	is, err := certlife.IssueACME(e.ctx, o)
	if err != nil {
		return err
	}
	before := ""
	if old != nil {
		before = certlife.KeyName(old) + ", expiring " + old.NotAfter.UTC().Format("2006-01-02") + " -> "
	}
	fmt.Fprintf(e.stdout, "Issued %s%s certificate for %s, valid until %s, by %s.\n", before, certlife.KeyName(is.Leaf), strings.Join(names, ", "),
		is.Leaf.NotAfter.UTC().Format("2006-01-02"), is.Leaf.Issuer.CommonName)
	if *certFile != "" {
		backups, err := certlife.Install(*certFile, *keyFile, is)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Replaced %s and %s (previous files: %s). Reload the server that uses them.\n", *certFile, *keyFile, strings.Join(backups, ", "))
	} else {
		base := strings.ReplaceAll(names[0], "*", "_")
		if err := os.WriteFile(base+".crt", is.ChainPEM, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(base+".key", is.KeyPEM, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Wrote %s.crt and %s.key.\n", base, base)
	}
	if *acmArn != "" {
		r := *region
		if r == "" {
			if parts := strings.Split(*acmArn, ":"); len(parts) > 3 {
				r = parts[3]
			}
		}
		cfg, err := awsconfig.LoadDefaultConfig(e.ctx, awsconfig.WithRegion(r))
		if err != nil {
			return err
		}
		d, err := certlife.ReimportACM(e.ctx, acm.NewFromConfig(cfg), *acmArn, is)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stdout, "Re-imported into %s (%s): everything using this ARN now serves the new certificate.\n", *acmArn, d.KeyAlgorithm)
	}
	return nil
}

func certACMRequest(e *env, args []string) error {
	fs := newFlags(e, "cert acm-request")
	var domains multiFlag
	fs.Var(&domains, "domain", "domain name (repeatable; the first is the certificate's main name)")
	keyType := fs.String("key-type", "ecdsa-p256", "ecdsa-p256, ecdsa-p384, rsa-3072 or rsa-4096")
	region := fs.String("region", "", "AWS region (default: from the environment)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var opts []func(*awsconfig.LoadOptions) error
	if *region != "" {
		opts = append(opts, awsconfig.WithRegion(*region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(e.ctx, opts...)
	if err != nil {
		return err
	}
	arn, err := certlife.RequestACM(e.ctx, acm.NewFromConfig(cfg), domains, *keyType)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Requested %s. Create the DNS validation records it lists (aws acm describe-certificate --certificate-arn %s), then point load balancers and distributions at the new ARN.\n", arn, arn)
	return nil
}

func certK8sRenew(e *env, args []string) error {
	fs := newFlags(e, "cert k8s-renew")
	kctx := fs.String("context", "", "kubeconfig context (default: the current context)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file")
	inCluster := fs.Bool("in-cluster", false, "use the pod's service account")
	ns := fs.String("namespace", "", "the Certificate's namespace")
	name := fs.String("name", "", "the cert-manager Certificate")
	alg := fs.String("algorithm", "ECDSA", "RSA, ECDSA or Ed25519")
	size := fs.Int("size", 256, "RSA bits (at least 2048) or ECDSA curve size (256, 384 or 521)")
	wait := fs.Duration("wait", 5*time.Minute, "how long to wait for the new certificate")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *ns == "" || *name == "" {
		return exitError{exitUsage, "cert k8s-renew needs --namespace and --name"}
	}
	cfg, err := loadK8s(e.ctx, *inCluster, *kubeconfig, *kctx)
	if err != nil {
		return err
	}
	api, err := k8sscan.NewAPI(cfg)
	if err != nil {
		return err
	}
	res, err := certlife.RenewCertManager(e.ctx, api, certlife.CertManagerOptions{Namespace: *ns, Name: *name, Algorithm: *alg, Size: *size, Wait: *wait})
	if err != nil {
		return err
	}
	from := res.Before
	if from == "" {
		from = "no certificate"
	}
	fmt.Fprintf(e.stdout, "%s/%s reissued: Secret %s went from %s to %s, valid until %s. New keys at every renewal (rotationPolicy: Always).\n",
		*ns, *name, res.Secret, from, res.After, res.NotAfter.UTC().Format("2006-01-02"))
	return nil
}

func cmdCMS(e *env, args []string) error {
	if len(args) == 0 || args[0] != "keygen" {
		return exitError{exitUsage, "usage: rewrap cms keygen [--kem ML-KEM-768|ML-KEM-1024] -o name"}
	}
	fs := newFlags(e, "cms keygen")
	out := fs.String("o", "", "writes name.key (private, mode 0600) and name.pub")
	kemName := fs.String("kem", "ML-KEM-768", "ML-KEM-768 or ML-KEM-1024")
	force := fs.Bool("force", false, "replace existing key files (the old private key is lost, and so is everything only it can open)")
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *out == "" {
		return exitError{exitUsage, "cms keygen needs -o"}
	}
	priv, pub, err := cmsx.GenerateKEMKey(*kemName)
	if err != nil {
		return err
	}
	if err := writeKeyFile(*out+".key", priv, 0o600, *force); err != nil {
		return err
	}
	if err := writeKeyFile(*out+".pub", pub, 0o644, *force); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Created %s key pair: %s.key (private) and %s.pub (recipient).\nOpenSSL 3.6+ reads both; to issue a certificate for it, use your CA with the public key.\n", *kemName, *out, *out)
	return nil
}

func cmdAge(e *env, args []string) error {
	if len(args) == 0 || args[0] != "keygen" {
		return exitError{exitUsage, "usage: rewrap age keygen -o identity.txt"}
	}
	fs := newFlags(e, "age keygen")
	out := fs.String("o", "", "identity file (written with mode 0600)")
	classical := fs.Bool("classical", false, "create a classical X25519 identity (for tests and legacy interop only)")
	force := fs.Bool("force", false, "replace an existing identity file (the old identity is lost, and so is everything only it can open)")
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *out == "" {
		return exitError{exitUsage, "age keygen needs -o"}
	}
	var secret, recipient, kind string
	if *classical {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			return err
		}
		secret, recipient, kind = id.String(), id.Recipient().String(), "classical X25519 (quantum-vulnerable)"
	} else {
		id, err := agex.GenerateIdentity()
		if err != nil {
			return err
		}
		secret, recipient, kind = id.String(), id.Recipient().String(), "post-quantum ML-KEM-768 + X25519"
	}
	content := fmt.Sprintf("# created by rewrap %s\n# public key: %s\n%s\n", time.Now().UTC().Format(time.RFC3339), recipient, secret)
	if err := writeKeyFile(*out, []byte(content), 0o600, *force); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Created %s age identity in %s\nRecipient: %s\n", kind, *out, recipient)
	return nil
}

// sameFile reports whether a and b name one file: the same path, or two
// paths (links included) to an existing file.
func sameFile(a, b string) bool {
	pa, _ := filepath.Abs(a)
	pb, _ := filepath.Abs(b)
	if pa == pb {
		return true
	}
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// writeKeyFile creates a key file that must not exist: an existing key is
// never replaced by accident (archives upgraded to it would be lost), a
// symbolic link is never followed, and the mode is the one given, never
// an existing file's. --force removes the old file first.
func writeKeyFile(path string, data []byte, mode os.FileMode, force bool) error {
	if fi, err := os.Lstat(path); err == nil {
		if !force {
			return exitError{exitUsage, fmt.Sprintf("%s exists: refusing to replace a key (pass --force to replace it, and lose what only it can open)", path)}
		}
		if fi.IsDir() {
			return fmt.Errorf("%s is a folder", path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// distinctKeyFiles refuses one path for the private and the public key.
func distinctKeyFiles(priv, pub string) error {
	a, _ := filepath.Abs(priv)
	b, _ := filepath.Abs(pub)
	if a == b {
		return exitError{exitUsage, "-o and --public name the same file: the public key would replace the private one"}
	}
	return nil
}
