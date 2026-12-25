//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// REM-3: migrating to a classical policy is not presented as an upgrade.
func TestMigratePromptSaysClassicalTargetIsNotAnUpgrade(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	cli(t, "", "keygen", "--keyring", kr, "--scheme", "X25519")
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)
	r := cli(t, "n\n", "migrate", "--keyring", kr, "--policy", "legacy-x25519", data)
	if r.code == 0 || strings.Contains(r.stderr, "Upgrade cryptography") || !strings.Contains(r.stderr, "NOT post-quantum") {
		t.Fatalf("prompt: %+v", r)
	}
	r = cli(t, "n\n", "migrate", "--keyring", kr, data)
	if !strings.Contains(r.stderr, "Upgrade cryptography") {
		t.Fatalf("prompt for a post-quantum policy: %+v", r)
	}
}

// REM-6: --keep-original was ignored for RWP (the originals were replaced),
// and --keep-original with --replace-original was accepted.
func TestKeepOriginalIsNotIgnored(t *testing.T) {
	dir := t.TempDir()
	cli(t, "", "demo", dir)
	data := filepath.Join(dir, "data")
	kr := filepath.Join(dir, "keys", "keyring.json")
	before, _ := os.ReadFile(filepath.Join(data, "backups", "ledger-2019-q4.db.rwp"))
	r := cli(t, "", "migrate", "--keyring", kr, "--keep-original", "--yes", data)
	if r.code != exitUsage || !strings.Contains(r.stderr, "RWP") {
		t.Fatalf("--keep-original with an RWP policy: %+v", r)
	}
	if after, _ := os.ReadFile(filepath.Join(data, "backups", "ledger-2019-q4.db.rwp")); len(before) == 0 || string(after) != string(before) {
		t.Fatal("an original was replaced")
	}
	r = cli(t, "", "migrate", "--keyring", kr, "--policy", "openpgp-pq", "--keep-original", "--replace-original", "--yes", data)
	if r.code != exitUsage || !strings.Contains(r.stderr, "contradict") {
		t.Fatalf("--keep-original --replace-original: %+v", r)
	}
}

// REM-5: the prompt says that in-place OpenPGP, age and CMS upgrades need
// post-quantum readers.
func TestInPlacePromptWarns(t *testing.T) {
	dir := t.TempDir()
	cli(t, "", "demo", dir)
	priv, pub := filepath.Join(dir, "k.asc"), filepath.Join(dir, "k.pub.asc")
	cli(t, "", "pgp", "keygen", "--email", "a@example.com", "-o", priv, "--public", pub)
	r := cli(t, "n\n", "migrate", filepath.Join(dir, "data"), "--policy", "openpgp-pq", "--pgp-key", priv, "--pgp-recipient", pub)
	if r.code == 0 || !strings.Contains(r.stderr, "replaced in place") || !strings.Contains(r.stderr, "--keep-original") {
		t.Fatalf("prompt: %+v", r)
	}
}

// REM-7: an attacker re-signs a changed document with a new key. verify
// --embedded-key must not exit 0 for it, or a script takes it as verified.
func TestEmbeddedKeyAloneDoesNotExitZero(t *testing.T) {
	dir := t.TempDir()
	attacker := filepath.Join(dir, "attacker.json")
	cli(t, "", "keygen", "--keyring", attacker, "--scheme", "Ed25519MLDSA65")
	doc := filepath.Join(dir, "doc.txt")
	os.WriteFile(doc, []byte("pay the attacker"), 0o644)
	if r := cli(t, "", "sign", "--keyring", attacker, doc); r.code != 0 {
		t.Fatalf("sign: %+v", r)
	}
	empty := filepath.Join(dir, "empty.json")
	r := cli(t, "", "verify", "--keyring", empty, "--embedded-key", doc+".rws")
	if r.code == 0 || !strings.Contains(r.stderr, "NOT VERIFIED") {
		t.Fatalf("unauthenticated signature exited 0: %+v", r)
	}
	if r := cli(t, "", "verify", "--keyring", empty, "--embedded-key", "--integrity-only", doc+".rws"); r.code != 0 || !strings.HasPrefix(r.stdout, "unauthenticated") {
		t.Fatalf("--integrity-only: %+v", r)
	}
	os.WriteFile(doc, []byte("pay the attacker more"), 0o644)
	if r := cli(t, "", "verify", "--keyring", empty, "--embedded-key", "--integrity-only", doc+".rws"); r.code == 0 {
		t.Fatalf("--integrity-only accepted a changed document: %+v", r)
	}
}

// REM-11: verify told people to import the signer's public key, but there
// was no command for it.
func TestKeysExportImport(t *testing.T) {
	dir := t.TempDir()
	signer, verifier := filepath.Join(dir, "signer.json"), filepath.Join(dir, "verifier.json")
	r := cli(t, "", "keygen", "--keyring", signer, "--scheme", "Ed25519MLDSA65")
	kid := strings.Fields(r.stdout)[0]
	pub := filepath.Join(dir, "signer.pub.json")
	if r := cli(t, "", "keys", "export", "--keyring", signer, "-o", pub, kid); r.code != 0 {
		t.Fatalf("export: %+v", r)
	}
	b, _ := os.ReadFile(pub)
	if strings.Contains(string(b), `"private"`) {
		t.Fatalf("export holds the private key: %s", b)
	}
	doc := filepath.Join(dir, "doc.txt")
	os.WriteFile(doc, []byte("contract"), 0o644)
	cli(t, "", "sign", "--keyring", signer, doc)
	if r := cli(t, "", "verify", "--keyring", verifier, doc+".rws"); r.code == 0 || !strings.Contains(r.stderr, "keys import") {
		t.Fatalf("verify before import: %+v", r)
	}
	if r := cli(t, "", "keys", "import", "--keyring", verifier, pub); r.code != 0 || !strings.Contains(r.stdout, kid) {
		t.Fatalf("import: %+v", r)
	}
	if r := cli(t, "", "verify", "--keyring", verifier, doc+".rws"); r.code != 0 || !strings.HasPrefix(r.stdout, "valid:") {
		t.Fatalf("verify after import: %+v", r)
	}
	if r := cli(t, "", "keys", "--keyring", verifier); !strings.Contains(r.stdout, kid) || !strings.Contains(r.stdout, "false") {
		t.Fatalf("keys: %+v", r)
	}

	// Adversarial: a file naming the signer's key ID with another key, and
	// a file carrying a private key, are refused.
	attacker := filepath.Join(dir, "attacker.json")
	r = cli(t, "", "keygen", "--keyring", attacker, "--scheme", "Ed25519MLDSA65")
	akid := strings.Fields(r.stdout)[0]
	evil := filepath.Join(dir, "evil.json")
	cli(t, "", "keys", "export", "--keyring", attacker, "-o", evil, akid)
	eb, _ := os.ReadFile(evil)
	os.WriteFile(evil, []byte(strings.Replace(string(eb), akid, kid, 1)), 0o644)
	fresh := filepath.Join(dir, "fresh.json")
	if r := cli(t, "", "keys", "import", "--keyring", fresh, evil); r.code == 0 {
		t.Fatalf("borrowed key ID imported: %+v", r)
	}
	if r := cli(t, "", "keys", "import", "--keyring", fresh, attacker); r.code == 0 {
		t.Fatalf("a keyring file imported: %+v", r)
	}
	var file struct {
		Keys []json.RawMessage `json:"keys"`
	}
	ab, _ := os.ReadFile(attacker)
	json.Unmarshal(ab, &file)
	withPrivate := filepath.Join(dir, "with-private.json")
	os.WriteFile(withPrivate, file.Keys[0], 0o600)
	if r := cli(t, "", "keys", "import", "--keyring", fresh, withPrivate); r.code == 0 || !strings.Contains(r.stderr, "private") {
		t.Fatalf("a private key imported: %+v", r)
	}
}

// REM-15: the missing-key error names the scheme to create, and keygen -h
// lists every scheme.
func TestMissingKeyErrorNamesScheme(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	cli(t, "", "keygen", "--keyring", kr)
	r := cli(t, "secret", "encrypt", "--keyring", kr, "-p", "pq-fips")
	if r.code == 0 || !strings.Contains(r.stderr, "keygen --scheme P256MLKEM768") {
		t.Fatalf("missing key: %+v", r)
	}
	r = cli(t, "", "keygen", "-h")
	for _, s := range []string{"X25519MLKEM768", "P256MLKEM768", "MLKEM1024", "Ed25519MLDSA65", "X25519", "Ed25519"} {
		if !strings.Contains(r.stderr+r.stdout, s) {
			t.Errorf("keygen -h does not list %s", s)
		}
	}
}

// REM-12: sign -o could replace the document it signs; two anchors with one
// name made a signature that never verifies; a missing anchor was easy to
// miss.
func TestSignAndAnchorSafety(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	cli(t, "", "keygen", "--keyring", kr, "--scheme", "Ed25519MLDSA65")
	doc := filepath.Join(dir, "doc.txt")
	os.WriteFile(doc, []byte("the contract"), 0o644)
	link := filepath.Join(dir, "link.txt")
	os.Symlink(doc, link)
	for _, o := range []string{doc, link, filepath.Join(dir, ".", "doc.txt")} {
		if r := cli(t, "", "sign", "--keyring", kr, "-o", o, doc); r.code == 0 {
			t.Fatalf("-o %s accepted: %+v", o, r)
		}
		if b, _ := os.ReadFile(doc); string(b) != "the contract" {
			t.Fatalf("-o %s replaced the document", o)
		}
	}
	os.MkdirAll(filepath.Join(dir, "a"), 0o755)
	os.MkdirAll(filepath.Join(dir, "b"), 0o755)
	os.WriteFile(filepath.Join(dir, "a", "old.sig"), []byte("sig a"), 0o644)
	os.WriteFile(filepath.Join(dir, "b", "old.sig"), []byte("sig b"), 0o644)
	if r := cli(t, "", "sign", "--keyring", kr, "--anchor", filepath.Join(dir, "a", "old.sig"), "--anchor", filepath.Join(dir, "b", "old.sig"), doc); r.code == 0 || !strings.Contains(r.stderr, "same name") {
		t.Fatalf("duplicate anchor names: %+v", r)
	}
	if r := cli(t, "", "sign", "--keyring", kr, "--anchor", filepath.Join(dir, "a", "old.sig"), "-o", filepath.Join(dir, "a", "old.sig"), doc); r.code == 0 {
		t.Fatalf("-o replacing an anchor: %+v", r)
	}
	// One anchor, not next to the signature.
	if r := cli(t, "", "sign", "--keyring", kr, "--anchor", filepath.Join(dir, "a", "old.sig"), doc); r.code != 0 {
		t.Fatalf("sign: %+v", r)
	}
	r := cli(t, "", "verify", "--keyring", kr, doc+".rws")
	if r.code != 0 || !strings.Contains(r.stderr, "old.sig") || !strings.Contains(r.stderr, "not found") {
		t.Fatalf("missing anchor not reported: %+v", r)
	}
	if r := cli(t, "", "verify", "--keyring", kr, "--require-anchors", doc+".rws"); r.code == 0 {
		t.Fatalf("--require-anchors with a missing anchor: %+v", r)
	}
	os.WriteFile(filepath.Join(dir, "old.sig"), []byte("sig a"), 0o644)
	if r := cli(t, "", "verify", "--keyring", kr, "--require-anchors", doc+".rws"); r.code != 0 || r.stderr != "" {
		t.Fatalf("--require-anchors with the anchor: %+v", r)
	}
}
