//go:build !rewrap_scanner && !rewrap_remediator && !rewrap_finder && !rewrap_agentwatch

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/miteshpant/rewrap"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/sig"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"

	"github.com/miteshpant/rewrap/pkg/agex"
)

type result struct {
	code           int
	stdout, stderr string
}

func cli(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return result{code, out.String(), errb.String()}
}

func TestVersionAndHelp(t *testing.T) {
	if r := cli(t, "", "version"); r.code != 0 || !strings.Contains(r.stdout, "rewrap") {
		t.Fatalf("version: %+v", r)
	}
	if r := cli(t, ""); r.code != 2 || !strings.Contains(r.stderr, "Usage") {
		t.Fatalf("no args: %+v", r)
	}
	if r := cli(t, "", "frobnicate"); r.code != 2 {
		t.Fatalf("unknown command: %+v", r)
	}
}

func TestKeygenEncryptDecrypt(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "keyring.json")
	if r := cli(t, "", "keygen", "--keyring", kr); r.code != 0 || !strings.Contains(r.stdout, "rk_") {
		t.Fatalf("keygen: %+v", r)
	}
	in := filepath.Join(dir, "plain.txt")
	os.WriteFile(in, []byte("top secret"), 0o644)
	enc := filepath.Join(dir, "plain.txt.rwp")
	// TR-14: a file written says so; data on stdout stays clean.
	if r := cli(t, "", "encrypt", "--keyring", kr, "-p", "pq-hybrid-25y", "-o", enc, in); r.code != 0 ||
		!strings.Contains(r.stderr, "Encrypted "+in+" to "+enc+` with policy "pq-hybrid-25y".`) {
		t.Fatalf("encrypt: %+v", r)
	}
	r := cli(t, "", "inspect", enc)
	if r.code != 0 || !strings.Contains(r.stdout, "pq-hybrid-25y") || !strings.Contains(r.stdout, `"type": "X25519MLKEM768"`) ||
		!strings.Contains(r.stdout, `"kid": "rk_`) || strings.Contains(r.stdout, `"KID"`) {
		t.Fatalf("inspect: %+v", r)
	}
	// decrypt to stdout, flags after the positional argument
	r = cli(t, "", "decrypt", enc, "--keyring", kr)
	if r.code != 0 || r.stdout != "top secret" {
		t.Fatalf("decrypt: %+v", r)
	}
	// stdin -> stdout pipeline
	r = cli(t, "piped", "encrypt", "--keyring", kr)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "RWP\x01") || strings.Contains(r.stderr, "Encrypted") {
		t.Fatalf("encrypt stdin: code=%d", r.code)
	}
	r2 := cli(t, r.stdout, "decrypt", "--keyring", kr)
	if r2.code != 0 || r2.stdout != "piped" {
		t.Fatalf("decrypt stdin: %+v", r2)
	}
}

func TestKeysAndPolicies(t *testing.T) {
	kr := filepath.Join(t.TempDir(), "k.json")
	cli(t, "", "keygen", "--keyring", kr, "--scheme", "X25519", "--label", "old")
	r := cli(t, "", "keys", "--keyring", kr)
	if r.code != 0 || !strings.Contains(r.stdout, "X25519") || !strings.Contains(r.stdout, "old") {
		t.Fatalf("keys: %+v", r)
	}
	r = cli(t, "", "policies")
	if r.code != 0 || !strings.Contains(r.stdout, "pq-hybrid") || !strings.Contains(r.stdout, "deprecated") {
		t.Fatalf("policies: %+v", r)
	}
}

func TestDemoScanMigrateFlow(t *testing.T) {
	dir := t.TempDir()
	r := cli(t, "", "demo", dir)
	if r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	data := filepath.Join(dir, "data")
	kr := filepath.Join(dir, "keys", "keyring.json")
	pgpKey := filepath.Join(dir, "keys", "pgp-private.asc")

	report := filepath.Join(dir, "report.html")
	r = cli(t, "", "scan", data, "-o", report)
	if r.code != 0 {
		t.Fatalf("scan: %+v", r)
	}
	html, _ := os.ReadFile(report)
	if !bytes.Contains(html, []byte("Quantum Exposure Report")) {
		t.Fatal("html report not written")
	}

	jsonOut := filepath.Join(dir, "scan.json")
	cli(t, "", "scan", data, "--format", "json", "-o", jsonOut)
	var res struct {
		Score   int
		Summary struct {
			QuantumVulnerable int `json:"quantum_vulnerable"`
		}
	}
	b, _ := os.ReadFile(jsonOut)
	if err := json.Unmarshal(b, &res); err != nil || res.Summary.QuantumVulnerable < 4 {
		t.Fatalf("scan json: %v %+v", err, res)
	}

	// CI gate: fail when anything is high or worse.
	if r := cli(t, "", "scan", data, "--format", "json", "-o", filepath.Join(dir, "x.json"), "--fail-on", "high"); r.code != 3 {
		t.Fatalf("--fail-on high: code %d", r.code)
	}

	r = cli(t, "", "plan", data, "--keyring", kr, "--pgp-key", pgpKey)
	if r.code != 0 || !strings.Contains(r.stdout, "planned") {
		t.Fatalf("plan: %+v", r)
	}
	r = cli(t, "", "migrate", data, "--keyring", kr, "--pgp-key", pgpKey, "--policy", "pq-hybrid", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "done") {
		t.Fatalf("migrate: %+v", r)
	}

	// After migrating, a re-scan shows less exposure. (The score itself can
	// stay at its floor: keys and certificates still need manual work.)
	cli(t, "", "scan", data, "--format", "json", "-o", jsonOut)
	var after struct {
		Score      int
		Assessment string
		Summary    struct {
			QuantumVulnerable int `json:"quantum_vulnerable"`
		}
	}
	b, _ = os.ReadFile(jsonOut)
	json.Unmarshal(b, &after)
	if after.Summary.QuantumVulnerable >= res.Summary.QuantumVulnerable || after.Score < res.Score || after.Assessment != "complete" {
		t.Fatalf("exposure did not drop: %+v -> %+v", res, after)
	}

	// report converts a saved scan.
	out := filepath.Join(dir, "converted.sarif")
	if r := cli(t, "", "report", jsonOut, "-o", out); r.code != 0 {
		t.Fatalf("report: %+v", r)
	}
	if s, _ := os.ReadFile(out); !bytes.Contains(s, []byte(`"2.1.0"`)) {
		t.Fatal("sarif not written")
	}
}

func TestMigrateRequiresConfirmation(t *testing.T) {
	dir := t.TempDir()
	cli(t, "", "demo", dir)
	r := cli(t, "n\n", "migrate", filepath.Join(dir, "data"), "--keyring", filepath.Join(dir, "keys", "keyring.json"))
	if r.code == 0 || !strings.Contains(r.stderr, "aborted") {
		t.Fatalf("migrate without --yes should ask: %+v", r)
	}
}

func TestErrorsAreReadable(t *testing.T) {
	r := cli(t, "", "decrypt", filepath.Join(t.TempDir(), "missing.rwp"))
	if r.code != 1 || !strings.Contains(r.stderr, "rewrap:") {
		t.Fatalf("missing file: %+v", r)
	}
	r = cli(t, "", "scan", "gs://bucket")
	if r.code != 1 {
		t.Fatalf("bad location: %+v", r)
	}
}

func TestDemoUploadToS3(t *testing.T) {
	srv := httptest.NewServer(gofakes3.New(s3mem.New()).Server())
	defer srv.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("REWRAP_S3_ENDPOINT", srv.URL)

	dir := t.TempDir()
	r := cli(t, "", "demo", dir, "--upload", "s3://legacy-backups/prod")
	if r.code != 0 || !strings.Contains(r.stdout, "Uploaded") {
		t.Fatalf("demo --upload: %+v", r)
	}
	r = cli(t, "", "scan", "s3://legacy-backups/prod", "--format", "json")
	if r.code != 0 || !strings.Contains(r.stdout, "s3://legacy-backups/prod/backups/") {
		t.Fatalf("scan s3: code=%d stderr=%s", r.code, r.stderr)
	}
	kr := filepath.Join(dir, "keys", "keyring.json")
	pk := filepath.Join(dir, "keys", "pgp-private.asc")
	r = cli(t, "", "migrate", "s3://legacy-backups/prod", "--keyring", kr, "--pgp-key", pk, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "5 done") {
		t.Fatalf("migrate s3: %+v", r)
	}
}

func TestKMSConfig(t *testing.T) {
	// Minimal Vault Transit fake: "ciphertext" is base64 of the plaintext reversed.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		rev := func(s string) string {
			b := []byte(s)
			for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
				b[i], b[j] = b[j], b[i]
			}
			return string(b)
		}
		if strings.Contains(r.URL.Path, "/encrypt/") {
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + rev(body["plaintext"])}})
		} else {
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": rev(strings.TrimPrefix(body["ciphertext"], "vault:v1:"))}})
		}
	}))
	defer srv.Close()
	t.Setenv("VAULT_TOKEN", "t")
	dir := t.TempDir()
	kmsCfg := filepath.Join(dir, "kms.json")
	os.WriteFile(kmsCfg, []byte(`{"vault": {"addr": "`+srv.URL+`", "key": "rewrap"}}`), 0o600)
	pol := filepath.Join(dir, "policies.json")
	os.WriteFile(pol, []byte(`{"policies": [{"name": "vault-25y", "kem": "kms:vault", "secrecy_years": 25}]}`), 0o600)
	kr := filepath.Join(dir, "k.json")

	r := cli(t, "kms secret", "encrypt", "--keyring", kr, "--kms-config", kmsCfg, "--policies", pol, "-p", "vault-25y")
	if r.code != 0 {
		t.Fatalf("encrypt via kms: %+v", r)
	}
	if insp := cli(t, r.stdout, "inspect"); !strings.Contains(insp.stdout, `"kms:vault"`) {
		t.Fatalf("inspect: %s", insp.stdout)
	}
	r2 := cli(t, r.stdout, "decrypt", "--keyring", kr, "--kms-config", kmsCfg, "--policies", pol)
	if r2.code != 0 || r2.stdout != "kms secret" {
		t.Fatalf("decrypt via kms: %+v", r2)
	}
}

func TestScanTLSEndpoints(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	target := "tls://" + strings.TrimPrefix(srv.URL, "https://")
	r := cli(t, "", "scan", target, "--format", "json")
	if r.code != 0 || !strings.Contains(r.stdout, `"TLS endpoint"`) || !strings.Contains(r.stdout, `"pq_key_exchange": "yes"`) {
		t.Fatalf("scan tls: %+v", r)
	}
	list := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(list, []byte("# endpoints\n"+target+"\n\n"), 0o644)
	r = cli(t, "", "scan", "--targets", list, "--format", "json")
	if r.code != 0 || !strings.Contains(r.stdout, `"objects": 1`) {
		t.Fatalf("scan --targets: %+v", r)
	}
}

// QA CRYPTO-10: encrypting new data under a classical-only policy works, as
// asked, but warns; a post-quantum policy does not.
func TestEncryptWarnsForClassicalPolicy(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	cli(t, "", "keygen", "--keyring", kr, "--scheme", "X25519")
	cli(t, "", "keygen", "--keyring", kr)
	r := cli(t, "secret", "encrypt", "--keyring", kr, "-p", "legacy-x25519")
	if r.code != 0 || len(r.stdout) == 0 || !strings.Contains(r.stderr, "not post-quantum") {
		t.Fatalf("legacy-x25519: %+v", r)
	}
	if r := cli(t, "secret", "encrypt", "--keyring", kr); r.code != 0 || r.stderr != "" {
		t.Fatalf("default policy: %+v", r)
	}
}

func TestScanDatabase(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	cli(t, "", "keygen", "--keyring", kr, "--scheme", "X25519")
	ct := cli(t, "ssn 123-45-6789", "encrypt", "--keyring", kr, "-p", "legacy-x25519").stdout
	dbPath := filepath.Join(dir, "app.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`CREATE TABLE customers (id INTEGER PRIMARY KEY, ssn BLOB, token TEXT, signing_key TEXT)`)
	db.Exec(`INSERT INTO customers(ssn, token, signing_key) VALUES (?, ?, ?)`, []byte(ct),
		"eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIn0.a2V5.aXY.Y2lwaGVy.dGFn",
		"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04fSeQ6tF1aY/PuoAoGCCqGSM49\nAwEHoUQDQgAEPR3tU2Fta9ktY+6P9G0cWO+0kETA6SOs38H63GGZzcY9g8U6gKGx\n0ZMN3tnN8YcNJtUeiu29lqFrMBwLSxBJmw==\n-----END EC PRIVATE KEY-----\n")
	db.Close()
	r := cli(t, "", "scan", "sqlite://"+dbPath, "--format", "json")
	if r.code != 0 {
		t.Fatalf("scan sqlite: %+v", r)
	}
	for _, want := range []string{`"RWP"`, `"JWE"`, `"Private key"`, "#customers/ssn/row-1"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestSignVerifyAndReanchor(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	if r := cli(t, "", "keygen", "--keyring", kr, "--scheme", "Ed25519MLDSA65"); r.code != 0 {
		t.Fatalf("keygen: %+v", r)
	}
	doc := filepath.Join(dir, "contract.pdf")
	old := filepath.Join(dir, "contract.pdf.sig")
	os.WriteFile(doc, []byte("%PDF-1.7 contract"), 0o644)
	os.WriteFile(old, []byte("classical RSA signature bytes"), 0o644)
	r := cli(t, "", "sign", "--keyring", kr, "--anchor", old, doc)
	if r.code != 0 {
		t.Fatalf("sign: %+v", r)
	}
	if r := cli(t, "", "verify", "--keyring", kr, doc+".rws"); r.code != 0 || !strings.Contains(r.stdout, "valid") || !strings.Contains(r.stdout, "1 anchor") {
		t.Fatalf("verify: %+v", r)
	}
	os.WriteFile(old, []byte("swapped"), 0o644)
	if r := cli(t, "", "verify", "--keyring", kr, doc+".rws"); r.code == 0 {
		t.Fatal("changed anchor verified")
	}
	os.WriteFile(old, []byte("classical RSA signature bytes"), 0o644)
	os.WriteFile(doc, []byte("%PDF-1.7 contract (edited)"), 0o644)
	if r := cli(t, "", "verify", "--keyring", kr, doc+".rws"); r.code == 0 || !strings.Contains(r.stderr+r.stdout, "changed") {
		t.Fatalf("edited document verified: %+v", r)
	}
	// Without the signer in the keyring, verification refuses unless asked
	// to use the embedded key (integrity only).
	os.WriteFile(doc, []byte("%PDF-1.7 contract"), 0o644)
	other := filepath.Join(dir, "other.json")
	if r := cli(t, "", "verify", "--keyring", other, doc+".rws"); r.code == 0 {
		t.Fatal("verified without a trusted key")
	}
	if r := cli(t, "", "verify", "--keyring", other, "--embedded-key", "--integrity-only", doc+".rws"); r.code != 0 || !strings.Contains(r.stdout, "embedded") {
		t.Fatalf("--embedded-key: %+v", r)
	}
}

// QA MIG-15: anyone can change a document and sign it again with a new
// key. The key embedded in the signature then verifies, so on its own it
// must not be reported as valid nor satisfy --require-pq; only a key the
// person verifying names (--signer) or holds authenticates the signer.
func TestEmbeddedKeyDoesNotAuthenticate(t *testing.T) {
	dir := t.TempDir()
	signerKR := filepath.Join(dir, "signer.json")
	r := cli(t, "", "keygen", "--keyring", signerKR, "--scheme", "Ed25519MLDSA65")
	if r.code != 0 {
		t.Fatalf("keygen: %+v", r)
	}
	kid := strings.Fields(r.stdout[strings.Index(r.stdout, "rk_"):])[0]
	attackerKR := filepath.Join(dir, "attacker.json")
	cli(t, "", "keygen", "--keyring", attackerKR, "--scheme", "Ed25519MLDSA65")
	doc := filepath.Join(dir, "doc.txt")
	os.WriteFile(doc, []byte("original"), 0o644)
	if r := cli(t, "", "sign", "--keyring", signerKR, "-o", doc+".rws", doc); r.code != 0 {
		t.Fatalf("sign: %+v", r)
	}
	evil := filepath.Join(dir, "evil.txt")
	os.WriteFile(evil, []byte("attacker edited"), 0o644)
	if r := cli(t, "", "sign", "--keyring", attackerKR, "-o", evil+".rws", evil); r.code != 0 {
		t.Fatalf("sign: %+v", r)
	}
	empty := filepath.Join(dir, "empty.json")

	r = cli(t, "", "verify", "--keyring", empty, "--embedded-key", "--integrity-only", evil+".rws", evil)
	if r.code != 0 || strings.HasPrefix(r.stdout, "valid") || !strings.Contains(r.stdout, "NOT authenticated") {
		t.Fatalf("embedded key alone reported as valid: %+v", r)
	}
	if r := cli(t, "", "verify", "--keyring", empty, "--embedded-key", "--require-pq", evil+".rws", evil); r.code == 0 {
		t.Fatalf("--require-pq satisfied by an unauthenticated key: %+v", r)
	}
	if r := cli(t, "", "verify", "--keyring", empty, "--embedded-key", "--require-pq", "--signer", kid, evil+".rws", evil); r.code == 0 {
		t.Fatalf("re-signed document accepted for --signer %s: %+v", kid, r)
	}
	r = cli(t, "", "verify", "--keyring", empty, "--embedded-key", "--require-pq", "--signer", kid, doc+".rws", doc)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "valid:") {
		t.Fatalf("the named signer's signature: %+v", r)
	}
	// An envelope claiming the named KID but embedding another key.
	b, _ := os.ReadFile(evil + ".rws")
	env, _ := sig.ParseEnvelope(b)
	env.KID = kid
	raw, _ := env.Marshal()
	os.WriteFile(evil+".rws", raw, 0o644)
	if r := cli(t, "", "verify", "--keyring", empty, "--embedded-key", "--signer", kid, evil+".rws", evil); r.code == 0 {
		t.Fatalf("embedded key with a borrowed key ID accepted: %+v", r)
	}
}

// QA CRYPTO-5: renaming an anchor in the envelope to "old\nsig.asc" kept the
// signature valid (the statement writes the newline as a space), so the
// forged anchor was "not found" and verify --require-pq exited 0.
func TestVerifyRejectsRenamedAnchor(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "k.json")
	if r := cli(t, "", "keygen", "--keyring", kr, "--scheme", "Ed25519MLDSA65"); r.code != 0 {
		t.Fatalf("keygen: %+v", r)
	}
	doc := filepath.Join(dir, "doc.txt")
	old := filepath.Join(dir, "old sig.asc")
	os.WriteFile(doc, []byte("hello"), 0o644)
	os.WriteFile(old, []byte("classical"), 0o644)
	if r := cli(t, "", "sign", "--keyring", kr, "--anchor", old, doc); r.code != 0 {
		t.Fatalf("sign: %+v", r)
	}
	os.WriteFile(old, []byte("FORGED"), 0o644)
	raw, _ := os.ReadFile(doc + ".rws")
	raw = bytes.Replace(raw, []byte(`"name": "old sig.asc"`), []byte(`"name": "old\nsig.asc"`), 1)
	os.WriteFile(doc+".rws", raw, 0o644)
	r := cli(t, "", "verify", "--keyring", kr, "--require-pq", doc+".rws")
	if r.code == 0 || !strings.Contains(r.stderr, "INVALID") {
		t.Fatalf("renamed anchor verified: %+v", r)
	}
}

// An envelope signed with a classical-only key in the keyring verifies, but
// is reported as classical, and --require-pq rejects it. An envelope whose
// algorithm differs from the keyring key's scheme is rejected outright.
func TestVerifyClassicalSignature(t *testing.T) {
	dir := t.TempDir()
	krPath := filepath.Join(dir, "k.json")
	kr, err := keyring.Open(krPath)
	if err != nil {
		t.Fatal(err)
	}
	k, err := kr.Generate("Ed25519", "old")
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Save(); err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "doc.txt")
	os.WriteFile(doc, []byte("d"), 0o644)
	env, err := sig.SignDocument(sig.SignRequest{Scheme: sig.Ed25519{}, KID: k.KID, Private: k.Private, Public: k.Public, Document: strings.NewReader("d")})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := env.Marshal()
	os.WriteFile(doc+".rws", raw, 0o644)
	r := cli(t, "", "verify", "--keyring", krPath, doc+".rws")
	if r.code != 0 || !strings.Contains(r.stdout, "classical") || !strings.Contains(r.stdout, "not quantum-safe") {
		t.Fatalf("classical verify: %+v", r)
	}
	if r := cli(t, "", "verify", "--keyring", krPath, "--require-pq", doc+".rws"); r.code == 0 {
		t.Fatalf("--require-pq accepted a classical signature: %+v", r)
	}
	// The envelope names a different algorithm from the key: refused.
	env.Alg = sig.NameHybrid
	raw, _ = env.Marshal()
	os.WriteFile(doc+".rws", raw, 0o644)
	if r := cli(t, "", "verify", "--keyring", krPath, doc+".rws"); r.code == 0 || !strings.Contains(r.stderr+r.stdout, "scheme") {
		t.Fatalf("algorithm mismatch accepted: %+v", r)
	}
}

func TestIndexCommand(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	dir := t.TempDir()
	list := filepath.Join(dir, "banks.txt")
	os.WriteFile(list, []byte(host+",bank\nopted-out.example,bank\n"), 0o644)
	optout := filepath.Join(dir, "optout.txt")
	os.WriteFile(optout, []byte("opted-out.example\n"), 0o644)
	out := filepath.Join(dir, "site")

	r := cli(t, "", "index", "--list", list, "--optout", optout, "--out", out)
	if r.code != 0 || !strings.Contains(r.stdout, "1 of 1") {
		t.Fatalf("index: %+v", r)
	}
	// Second run uses the first as the previous snapshot and extends history.
	prev := filepath.Join(dir, "prev.json")
	b, _ := os.ReadFile(filepath.Join(out, "latest.json"))
	os.WriteFile(prev, b, 0o644)
	hist := filepath.Join(out, "history.json")
	r = cli(t, "", "index", "--list", list, "--optout", optout, "--out", out, "--previous", prev, "--history", hist)
	if r.code != 0 {
		t.Fatalf("second index run: %+v", r)
	}
	html, _ := os.ReadFile(filepath.Join(out, "index.html"))
	if !bytes.Contains(html, []byte("Quantum Readiness Index")) || bytes.Contains(html, []byte("opted-out.example")) {
		t.Fatal("dashboard missing or opt-out ignored")
	}
	if r := cli(t, "", "index", "--out", out); r.code != 2 {
		t.Fatalf("index without lists: %+v", r)
	}
}

func TestPGPUpgradeFlow(t *testing.T) {
	dir := t.TempDir()
	cli(t, "", "demo", dir)
	data := filepath.Join(dir, "data")
	priv := filepath.Join(dir, "pq-private.asc")
	pub := filepath.Join(dir, "pq-public.asc")
	r := cli(t, "", "pgp", "keygen", "--name", "Archive PQ", "--email", "archive@example.com", "-o", priv, "--public", pub)
	if r.code != 0 || !strings.Contains(r.stdout, "ML-KEM-768") {
		t.Fatalf("pgp keygen: %+v", r)
	}
	if st, _ := os.Stat(priv); st.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v", st.Mode().Perm())
	}
	old := filepath.Join(dir, "keys", "pgp-private.asc")
	r = cli(t, "", "migrate", data, "--policy", "openpgp-pq", "--pgp-key", old, "--pgp-key", priv, "--pgp-recipient", pub, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "2 done") || !strings.Contains(r.stdout, "upgrade-openpgp") {
		t.Fatalf("migrate to openpgp-pq: %+v", r)
	}
	// The archives are still .gpg files, now post-quantum.
	r = cli(t, "", "scan", filepath.Join(data, "archive"), "--format", "json")
	if r.code != 0 || !strings.Contains(r.stdout, "ML-KEM-768+X25519") || strings.Contains(r.stdout, `"quantum_vulnerable": true`) {
		t.Fatalf("rescan: %s", r.stdout)
	}
	if r := cli(t, "", "migrate", data, "--policy", "openpgp-pq", "--pgp-key", priv, "--yes"); r.code == 0 {
		t.Fatal("openpgp policy without --pgp-recipient accepted")
	}
}

func TestPGPKeepOriginalFlag(t *testing.T) {
	dir := t.TempDir()
	cli(t, "", "demo", dir)
	priv, pub := filepath.Join(dir, "k.asc"), filepath.Join(dir, "k.pub.asc")
	cli(t, "", "pgp", "keygen", "--email", "a@example.com", "-o", priv, "--public", pub)
	r := cli(t, "", "migrate", filepath.Join(dir, "data"), "--policy", "openpgp-pq", "--keep-original",
		"--pgp-key", filepath.Join(dir, "keys", "pgp-private.asc"), "--pgp-key", priv, "--pgp-recipient", pub, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, ".pq.gpg") {
		t.Fatalf("--keep-original: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "archive", "finance-2018.tar.gpg")); err != nil {
		t.Fatal("original removed")
	}
}

func TestAgeUpgradeFlow(t *testing.T) {
	dir := t.TempDir()
	cli(t, "", "demo", dir)
	data := filepath.Join(dir, "data")
	// Add a classical age file next to the demo data.
	oldID := filepath.Join(dir, "old-id.txt")
	r := cli(t, "", "age", "keygen", "--classical", "-o", oldID)
	if r.code != 0 {
		t.Fatalf("classical keygen: %+v", r)
	}
	oldRecipient := strings.TrimSpace(r.stdout[strings.Index(r.stdout, "age1"):])
	oldRecipient = strings.Fields(oldRecipient)[0]
	var buf bytes.Buffer
	rc, _ := age.ParseX25519Recipient(oldRecipient)
	agex.Encrypt(&buf, strings.NewReader("old secrets"), []age.Recipient{rc}, false)
	os.WriteFile(filepath.Join(data, "backups", "secrets.age"), buf.Bytes(), 0o644)

	newID := filepath.Join(dir, "pq-id.txt")
	r = cli(t, "", "age", "keygen", "-o", newID)
	if r.code != 0 || !strings.Contains(r.stdout, "age1pq1") {
		t.Fatalf("age keygen: %+v", r)
	}
	recipient := strings.Fields(r.stdout[strings.Index(r.stdout, "age1pq1"):])[0]
	r = cli(t, "", "migrate", data, "--policy", "age-pq", "--age-identity", oldID, "--age-identity", newID, "--age-recipient", recipient, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "1 done") || !strings.Contains(r.stdout, "upgrade-age") {
		t.Fatalf("migrate age-pq: %+v", r)
	}
	after, _ := os.ReadFile(filepath.Join(data, "backups", "secrets.age"))
	if !agex.IsPostQuantum(after) {
		t.Fatal("age file not upgraded")
	}
}

func TestBoardCommand(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if r := cli(t, "", "demo", data); r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	scanFile := filepath.Join(dir, "scan.json")
	if r := cli(t, "", "scan", data, "--format", "json", "-o", scanFile); r.code != 0 && r.code != 3 {
		t.Fatalf("scan: %+v", r)
	}
	cfg := filepath.Join(dir, "plan.json")
	os.WriteFile(cfg, []byte(`{"organization":"Example Corp","systems":[{"id":"demo","name":"Demo data","owner":"sec@example.com",
		"classification":"restricted","exposure":"backup","patterns":["`+filepath.ToSlash(data)+`"],"target_date":"2027-06-30"}]}`), 0o600)
	html := filepath.Join(dir, "board.html")
	if r := cli(t, "", "board", "--config", cfg, "-o", html, scanFile); r.code != 0 {
		t.Fatalf("board: %+v", r)
	}
	b, _ := os.ReadFile(html)
	if !strings.Contains(string(b), "Demo data") || !strings.Contains(string(b), "Example Corp") {
		t.Fatal("board report missing system or organization")
	}
	r := cli(t, "", "board", "--config", cfg, "--format", "csv", scanFile)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "score,location") || !strings.Contains(r.stdout, "demo") {
		t.Fatalf("csv: %+v", r)
	}
	r = cli(t, "", "board", "--format", "json", scanFile)
	if r.code != 0 || !strings.Contains(r.stdout, `"top_risks"`) {
		t.Fatalf("json without config: %+v", r)
	}
	os.WriteFile(cfg, []byte(`{"exceptions":[{"id":"x","pattern":"/","reason":"r"}]}`), 0o600)
	if r := cli(t, "", "board", "--config", cfg, scanFile); r.code == 0 || !strings.Contains(r.stderr, "approver") {
		t.Fatalf("invalid config accepted: %+v", r)
	}
}

func TestDrillCommand(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if r := cli(t, "", "demo", data); r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	scanFile := filepath.Join(dir, "scan.json")
	if r := cli(t, "", "scan", data, "--format", "json", "-o", scanFile); r.code != 0 && r.code != 3 {
		t.Fatalf("scan: %+v", r)
	}
	root := filepath.ToSlash(filepath.Join(data, "data")) // demo writes the files under data/
	cfg := filepath.Join(dir, "plan.json")
	os.WriteFile(cfg, []byte(`{"organization":"Example Corp","systems":[
		{"id":"backups","name":"Backups","owner":"ops@example.com","classification":"restricted","patterns":["`+root+`/backups/","`+root+`/archive/"]},
		{"id":"identity","name":"Identity","owner":"iam@example.com","patterns":["`+root+`/keys/","`+root+`/certs/","`+root+`/tokens/"]}]}`), 0o600)

	r := cli(t, "", "drill", "--list")
	if r.code != 0 || !strings.Contains(r.stdout, "quantum") || !strings.Contains(r.stdout, "library (") && !strings.Contains(r.stdout, "library") {
		t.Fatalf("list: %+v", r)
	}
	r = cli(t, "", "drill", "--config", cfg, scanFile)
	if r.code != 0 || !strings.Contains(r.stdout, "Agility score:") || !strings.Contains(r.stdout, "Backups") {
		t.Fatalf("text: %+v", r)
	}
	r = cli(t, "", "drill", "--config", cfg, "--format", "json", scanFile)
	var rep struct {
		Score    int `json:"score"`
		Affected int `json:"affected"`
		Items    []struct {
			Path string `json:"path"`
		} `json:"items"`
	}
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &rep) != nil || rep.Affected == 0 || len(rep.Items) == 0 {
		t.Fatalf("json: %+v", r)
	}
	html := filepath.Join(dir, "drill.html")
	if r := cli(t, "", "drill", "--config", cfg, "-o", html, scanFile); r.code != 0 || !strings.Contains(r.stderr, "agility score") {
		t.Fatalf("html: %+v", r)
	}
	if b, _ := os.ReadFile(html); !strings.Contains(string(b), "Example Corp") {
		t.Fatal("HTML report without the organization")
	}
	if r := cli(t, "", "drill", "--config", cfg, "--min-score", "101", scanFile); r.code != 3 {
		t.Fatalf("--min-score should fail the gate: %+v", r)
	}
	if r := cli(t, "", "drill", "--scenario", "library-flaw", scanFile); r.code != 2 || !strings.Contains(r.stderr, "library") {
		t.Fatalf("missing parameter accepted: %+v", r)
	}
	if r := cli(t, "", "drill", "--scenario", "no-such-scenario", scanFile); r.code != 2 {
		t.Fatalf("unknown scenario accepted: %+v", r)
	}
	custom := filepath.Join(dir, "scenario.json")
	os.WriteFile(custom, []byte(`{"id":"no-pgp","name":"OpenPGP archives go","summary":"s","replace":"age","retire":[{"formats":["OpenPGP message"]}]}`), 0o600)
	r = cli(t, "", "drill", "--scenario", custom, "--format", "json", scanFile)
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &rep) != nil || rep.Affected == 0 {
		t.Fatalf("custom scenario: %+v", r)
	}
	for _, it := range rep.Items {
		if it.Path != "reencrypt" {
			t.Errorf("OpenPGP archives are re-encrypted, got %s", it.Path)
		}
	}
	r = cli(t, "", "drill", "--config", cfg, "--format", "cyclonedx", scanFile)
	if r.code != 0 || !strings.Contains(r.stdout, `"rewrap:drill:switch_path"`) || !strings.Contains(r.stdout, `"rewrap:drill:system"`) || !strings.Contains(r.stdout, `"bomFormat": "CycloneDX"`) {
		t.Fatalf("cyclonedx: %+v", r)
	}
	r = cli(t, "", "drill", "--param", "nonsense", scanFile)
	if r.code != 2 {
		t.Fatalf("bad --param accepted: %+v", r)
	}
}

func TestVersionVerify(t *testing.T) {
	defer func(v string) { rewrap.Version = v }(rewrap.Version)
	for _, c := range []struct {
		version, tag string
		dev          bool
	}{{"0.4.0", "v0.4.0", false}, {"v0.4.0", "v0.4.0", false}, {"0.5.0-dev", "v0.5.0-dev", true}} {
		rewrap.Version = c.version
		r := cli(t, "", "version", "--verify")
		if r.code != 0 {
			t.Fatalf("version --verify: %+v", r)
		}
		for _, want := range []string{"SHA-256", "gh attestation verify", "--repo miteshpant/rewrap", "cosign verify-blob", "SHA256SUMS.sigstore.json", "repro-check.sh",
			// Exact signer identities: a regexp ending in "@" accepts a
			// signature made by the workflow on any branch or tag.
			"--signer-workflow miteshpant/rewrap/.github/workflows/release.yml",
			"--certificate-identity https://github.com/miteshpant/rewrap/.github/workflows/release.yml@refs/tags/" + c.tag,
			"--source-ref refs/tags/" + c.tag,
			"rewrap_" + strings.TrimPrefix(c.tag, "v") + "_" + runtime.GOOS + "_" + runtime.GOARCH,
		} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("%s: missing %q in:\n%s", c.version, want, r.stdout)
			}
		}
		if strings.Contains(r.stdout, "development build") != c.dev {
			t.Errorf("%s: development-build notice should be %v", c.version, c.dev)
		}
		for _, bad := range []string{"identity-regexp", "<version>", "<os>"} {
			if strings.Contains(r.stdout, bad) {
				t.Errorf("unexpected %q in:\n%s", bad, r.stdout)
			}
		}
	}
}

func TestLibsCommand(t *testing.T) {
	dir := t.TempDir()
	lib := append(bytes.Repeat([]byte("\x7fELF"), 10), []byte("\x00OpenSSL 3.0.13 30 Jan 2024\x00")...)
	os.WriteFile(filepath.Join(dir, "libcrypto.so.3"), lib, 0o644)
	r := cli(t, "", "libs", dir, "--format", "json")
	if r.code != 0 && r.code != 3 || !strings.Contains(r.stdout, "OpenSSL 3.0.13") || !strings.Contains(r.stdout, `"confidence"`) {
		t.Fatalf("libs: %+v", r)
	}
	if r := cli(t, "", "libs", dir, "--fail-on", "high"); r.code != 3 {
		t.Fatalf("fail-on gate: %+v", r)
	}
	if r := cli(t, "", "libs", "--matrix"); r.code != 0 || !strings.Contains(r.stdout, "OpenSSL") || !strings.Contains(r.stdout, "3.5.0") {
		t.Fatalf("matrix: %+v", r)
	}
}

func TestImportCBOM(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "acme.cdx.json")
	os.WriteFile(in, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"Gateway","version":"7"}},
		"components":[{"type":"library","bom-ref":"l","name":"tls"},{"type":"cryptographic-asset","bom-ref":"a","name":"RSA-2048",
		"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","nistQuantumSecurityLevel":0}}}],
		"dependencies":[{"ref":"l","dependsOn":["a"]}]}`), 0o600)
	out := filepath.Join(dir, "acme.json")
	if r := cli(t, "", "import-cbom", "--vendor", "acme", "-o", out, in); r.code != 0 {
		t.Fatalf("import: %+v", r)
	}
	r := cli(t, "", "board", "--format", "csv", out)
	if r.code != 0 || !strings.Contains(r.stdout, "cbom://acme/Gateway 7/tls") {
		t.Fatalf("imported CBOM not usable by board: %+v", r)
	}
}

func TestRemediateAndPQCheck(t *testing.T) {
	r := cli(t, "", "remediate")
	if r.code != 0 || !strings.Contains(r.stdout, "nginx") || !strings.Contains(r.stdout, "aws-elb") {
		t.Fatalf("remediate list: %+v", r)
	}
	r = cli(t, "", "remediate", "nginx")
	if r.code != 0 || !strings.Contains(r.stdout, "ssl_ecdh_curve X25519MLKEM768:X25519") || !strings.Contains(r.stdout, "OpenSSL 3.5") {
		t.Fatalf("remediate nginx: %+v", r)
	}
	if r := cli(t, "", "remediate", "iis"); r.code != 2 {
		t.Fatalf("unknown platform: %+v", r)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	target := "tls://" + strings.TrimPrefix(srv.URL, "https://")
	r = cli(t, "", "pqcheck", target)
	if r.code != 0 || !strings.Contains(r.stdout, "ok") || !strings.Contains(r.stdout, "X25519MLKEM768") {
		t.Fatalf("pqcheck: %+v", r)
	}
	if r := cli(t, "", "aws"); r.code != 2 || !strings.Contains(r.stderr, "--region") {
		t.Fatalf("aws without region: %+v", r)
	}
}

func TestMisuseCommand(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module m\n\ngo 1.24\n"), 0o644)
	src := "package m\n\nimport (\n\t\"crypto/cipher\"\n\t\"math/rand\"\n)\n\nfunc Key() []byte {\n\tkey := make([]byte, 32)\n\trand.Read(key)\n\treturn key\n}\n\nfunc Seal(a cipher.AEAD, m []byte) []byte {\n\treturn a.Seal(nil, make([]byte, 12), m, nil)\n}\n"
	os.WriteFile(filepath.Join(dir, "k.go"), []byte(src), 0o644)
	r := cli(t, "", "misuse", dir, "--format", "sarif")
	if r.code != 0 || !strings.Contains(r.stdout, "rewrap/go-static-nonce") || !strings.Contains(r.stdout, "rewrap/go-math-rand-secret") {
		t.Fatalf("misuse sarif: %+v", r)
	}
	if r := cli(t, "", "misuse", dir, "--fail-on", "critical"); r.code != 3 {
		t.Fatalf("gate: %+v", r)
	}
	r = cli(t, "", "misuse", dir, "--fix")
	if r.code != 0 || !strings.Contains(r.stderr, "fixed 1") {
		t.Fatalf("fix: %+v", r)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "k.go"))
	if !strings.Contains(string(b), `"crypto/rand"`) || strings.Contains(string(b), `"math/rand"`) {
		t.Fatalf("not fixed:\n%s", b)
	}
	// The static nonce needs a human: still reported.
	if r := cli(t, "", "misuse", dir, "--fail-on", "critical"); r.code != 3 || !strings.Contains(r.stdout, "nonce") {
		t.Fatalf("after fix: %+v", r)
	}
	if r := cli(t, "", "misuse", "--rules"); r.code != 0 || !strings.Contains(r.stdout, "go-ecb-mode") {
		t.Fatalf("rules: %+v", r)
	}
}

func TestDefaultSecrecyIsTenYears(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x.txt"), []byte("x"), 0o644)
	out := filepath.Join(dir, "s.json")
	cli(t, "", "scan", dir, "--format", "json", "-o", out)
	b, _ := os.ReadFile(out)
	var res struct {
		Secrecy int `json:"secrecy_years"`
	}
	json.Unmarshal(b, &res)
	if res.Secrecy != 10 {
		t.Fatalf("default secrecy horizon %d, want 10 (the same as rewrap aws and plans)", res.Secrecy)
	}
}

func TestCloudCommandsNeedScope(t *testing.T) {
	for _, args := range [][]string{{"azure"}, {"gcp"}, {"aws"}} {
		r := cli(t, "", args...)
		if r.code != 2 || !strings.Contains(r.stderr, "read-only") {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

func TestScanSummaryExplainsScore(t *testing.T) {
	dir := t.TempDir()
	if r := cli(t, "", "demo", dir); r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	r := cli(t, "", "scan", filepath.Join(dir, "data"), "--secrecy-years", "25")
	if !strings.Contains(r.stdout, "Held below 40 by ") || strings.Contains(r.stdout, "Exposure score: 0/100") {
		t.Fatalf("summary does not explain the score, or it saturated:\n%s", r.stdout)
	}
}

// CMS messages encrypted by OpenSSL to an RSA key are upgraded to ML-KEM
// in place; a rescan no longer reports them as quantum-vulnerable.
func TestMigrateCMS(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)
	os.WriteFile(filepath.Join(dir, "msg.txt"), []byte("board minutes\n"), 0o600)
	cnf := filepath.Join(dir, "req.cnf")
	os.WriteFile(cnf, []byte("[req]\ndistinguished_name=dn\n[dn]\n"), 0o600)
	sh := func(args ...string) {
		c := exec.Command("openssl", args...)
		c.Dir, c.Env = dir, append(os.Environ(), "OPENSSL_CONF=/dev/null")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	sh("req", "-config", "req.cnf", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "old.key", "-out", "old.crt", "-subj", "/CN=old", "-days", "2")
	sh("cms", "-encrypt", "-aes-256-cbc", "-in", "msg.txt", "-outform", "DER", "-out", "data/minutes.p7m", "old.crt")
	sh("cms", "-encrypt", "-in", "msg.txt", "-out", "data/mail.eml", "old.crt")

	kp := filepath.Join(dir, "pq")
	if r := cli(t, "", "cms", "keygen", "-o", kp); r.code != 0 {
		t.Fatalf("cms keygen: %+v", r)
	}
	// Without the new private key the result cannot be verified: nothing changes.
	r := cli(t, "", "migrate", data, "--policy", "cms-pq", "--cms-key", filepath.Join(dir, "old.key"), "--cms-recipient", kp+".pub", "--yes")
	if r.code == 0 || !strings.Contains(r.stdout, "include the new ML-KEM private key") {
		t.Fatalf("unverifiable migrate: %+v", r)
	}
	r = cli(t, "", "migrate", data, "--policy", "cms-pq", "--cms-key", filepath.Join(dir, "old.key"), "--cms-key", kp+".key", "--cms-recipient", kp+".pub", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "2 done") || !strings.Contains(r.stdout, "upgrade-cms") {
		t.Fatalf("migrate cms-pq: %+v", r)
	}
	// QA MIG-14: plan says what migrate does, here that nothing is left.
	r = cli(t, "", "plan", data, "--policy", "cms-pq", "--cms-key", kp+".key", "--cms-recipient", kp+".pub")
	if r.code != 0 || !strings.Contains(r.stdout, "already ML-KEM") || !strings.Contains(r.stdout, "0 planned") {
		t.Fatalf("plan after the upgrade: %+v", r)
	}
	r = cli(t, "", "migrate", data, "--policy", "cms-pq", "--cms-key", kp+".key", "--cms-recipient", kp+".pub", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "already ML-KEM") {
		t.Fatalf("second run: %+v", r)
	}
	r = cli(t, "", "scan", data, "--format", "json")
	if strings.Contains(r.stdout, `"RSA"`) || !strings.Contains(r.stdout, "ML-KEM-768") {
		t.Fatalf("rescan: %s", r.stdout)
	}
}

// QA CRYPTO-10: cms-pq takes ML-KEM-768 recipients; ML-KEM-1024 works
// through a CMS policy of one's own, and the refusal says how.
func TestMigrateCMSMLKEM1024(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)
	os.WriteFile(filepath.Join(dir, "msg.txt"), []byte("board minutes\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "req.cnf"), []byte("[req]\ndistinguished_name=dn\n[dn]\n"), 0o600)
	for _, args := range [][]string{
		{"req", "-config", "req.cnf", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "old.key", "-out", "old.crt", "-subj", "/CN=old", "-days", "2"},
		{"cms", "-encrypt", "-aes-256-cbc", "-in", "msg.txt", "-outform", "DER", "-out", "data/minutes.p7m", "old.crt"},
	} {
		c := exec.Command("openssl", args...)
		c.Dir, c.Env = dir, append(os.Environ(), "OPENSSL_CONF=/dev/null")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	kp := filepath.Join(dir, "pq1024")
	if r := cli(t, "", "cms", "keygen", "--kem", "ML-KEM-1024", "-o", kp); r.code != 0 {
		t.Fatalf("cms keygen: %+v", r)
	}
	old := filepath.Join(dir, "old.key")
	r := cli(t, "", "migrate", data, "--policy", "cms-pq", "--cms-key", old, "--cms-key", kp+".key", "--cms-recipient", kp+".pub", "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, `"kem": "ML-KEM-1024"`) {
		t.Fatalf("cms-pq with an ML-KEM-1024 recipient: %+v", r)
	}
	pol := filepath.Join(dir, "policies.json")
	os.WriteFile(pol, []byte(`{"policies": [{"name": "cms-pq-1024", "format": "cms", "kem": "ML-KEM-1024", "secrecy_years": 25}]}`), 0o600)
	r = cli(t, "", "migrate", data, "--policies", pol, "--policy", "cms-pq-1024", "--cms-key", old, "--cms-key", kp+".key", "--cms-recipient", kp+".pub", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "1 done") {
		t.Fatalf("migrate cms-pq-1024: %+v", r)
	}
	if r := cli(t, "", "scan", data, "--format", "json"); !strings.Contains(r.stdout, "ML-KEM-1024") {
		t.Fatalf("rescan: %s", r.stdout)
	}
}

// ZipCrypto archives are re-encrypted with AES-256 under the same
// password; the password is read from a file, never from arguments.
func TestMigrateZip(t *testing.T) {
	zipBin, err := exec.LookPath("zip")
	if err != nil {
		t.Skip("zip not installed")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte(strings.Repeat("payroll\n", 100)), 0o600)
	c := exec.Command(zipBin, "-q", "-P", "hunter2", filepath.Join(data, "payroll.zip"), "a.txt")
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("zip: %v %s", err, out)
	}
	r := cli(t, "", "scan", data)
	if !strings.Contains(r.stdout, "ZipCrypto") {
		t.Fatalf("scan before: %s", r.stdout)
	}
	if r := cli(t, "", "migrate", data, "--policy", "zip-aes256", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "--zip-password-file") {
		t.Fatalf("no password: %+v", r)
	}
	wrong := filepath.Join(dir, "wrong.txt")
	os.WriteFile(wrong, []byte("nope\n"), 0o600)
	if r := cli(t, "", "migrate", data, "--policy", "zip-aes256", "--zip-password-file", wrong, "--yes"); r.code == 0 || !strings.Contains(r.stdout, "wrong password") {
		t.Fatalf("wrong password: %+v", r)
	}
	pw := filepath.Join(dir, "pw.txt")
	os.WriteFile(pw, []byte("hunter2\n"), 0o600)
	r = cli(t, "", "migrate", data, "--policy", "zip-aes256", "--zip-password-file", pw, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "1 done") || !strings.Contains(r.stdout, "1 entry re-encrypted with AES-256 (were 1 ZipCrypto)") {
		t.Fatalf("migrate zip: %+v", r)
	}
	// QA CRYPTO-8: a broken ZipCrypto copy can reveal the password, which
	// still opens the upgraded archive: say so when it is kept.
	if !strings.Contains(r.stdout, "password is unchanged") || !strings.Contains(r.stderr, "warning: ZIP archives upgraded from ZipCrypto keep their current password") {
		t.Fatalf("no warning about the kept password: %+v", r)
	}
	r = cli(t, "", "scan", data)
	if strings.Contains(r.stdout, "ZipCrypto") || !strings.Contains(r.stdout, "WinZip AES-256") {
		t.Fatalf("scan after: %s", r.stdout)
	}
	// With a new password there is nothing to warn about.
	c = exec.Command(zipBin, "-q", "-P", "hunter2", filepath.Join(data, "payroll2.zip"), "a.txt")
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("zip: %v %s", err, out)
	}
	newPw := filepath.Join(dir, "new.txt")
	os.WriteFile(newPw, []byte("correct horse battery staple\n"), 0o600)
	os.Remove(filepath.Join(data, "payroll.zip"))
	r = cli(t, "", "migrate", data, "--policy", "zip-aes256", "--zip-password-file", pw, "--zip-new-password-file", newPw, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "1 done") || strings.Contains(r.stdout+r.stderr, "unchanged") {
		t.Fatalf("migrate zip with a new password: %+v", r)
	}
}

// QA SCAN-21: a negative secrecy horizon is refused, and one object is
// "1 object".
func TestSecrecyYearsAndSummaryWording(t *testing.T) {
	dir := t.TempDir()
	if r := cli(t, "", "scan", dir, "--secrecy-years", "-5"); r.code == 0 || !strings.Contains(r.stderr, "0 or more years") {
		t.Errorf("negative secrecy accepted: %+v", r)
	}
	os.WriteFile(filepath.Join(dir, "a.enc"), []byte("Salted__12345678xxxxxxxxxxxxxxxx"), 0o600)
	if r := cli(t, "", "scan", dir); !strings.Contains(r.stdout, ": 1 object, 1 with cryptography") {
		t.Errorf("summary: %s", r.stdout)
	}
}

// QA MIG-11: "decrypt -o" into a path it cannot rename onto (a folder) must
// fail without leaving the plaintext behind in a hidden staging file.
func TestDecryptOutputFailureLeavesNoPlaintext(t *testing.T) {
	dir := t.TempDir()
	kr := filepath.Join(dir, "keyring.json")
	if r := cli(t, "", "keygen", "--keyring", kr); r.code != 0 {
		t.Fatalf("keygen: %+v", r)
	}
	in := filepath.Join(dir, "plain.txt")
	os.WriteFile(in, []byte("first secret"), 0o644)
	out := filepath.Join(dir, "out")
	os.Mkdir(out, 0o755)
	enc := filepath.Join(out, "s.rwp")
	if r := cli(t, "", "encrypt", "--keyring", kr, "-o", enc, in); r.code != 0 {
		t.Fatalf("encrypt: %+v", r)
	}
	if fi, err := os.Stat(enc); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("encrypted output should be private: %v %v", fi, err)
	}
	os.Mkdir(filepath.Join(out, "existing-dir"), 0o755)
	if r := cli(t, "", "decrypt", "--keyring", kr, "-o", filepath.Join(out, "existing-dir"), enc); r.code == 0 {
		t.Fatalf("decrypt onto a folder should fail: %+v", r)
	}
	ents, _ := os.ReadDir(out)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".rewrap-") {
			b, _ := os.ReadFile(filepath.Join(out, e.Name()))
			t.Fatalf("staging file %s left behind holding %q", e.Name(), b)
		}
	}
}

// QA MIG-16: an OpenPGP message without integrity protection (MDC) is
// refused with a plain explanation, not as a key problem.
func TestPGPWithoutMDCIsExplained(t *testing.T) {
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not installed")
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "g")
	os.Mkdir(home, 0o700)
	t.Cleanup(func() { exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run() })
	g := func(args ...string) {
		c := exec.Command(gpg, append([]string{"--homedir", home, "-q", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--trust-model", "always"}, args...)...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Skipf("gpg %v: %v %s", args, err, out)
		}
	}
	g("--quick-gen-key", "t <t@example.com>", "rsa2048", "encr,sign", "never")
	g("-a", "-o", "sec.asc", "--export-secret-keys", "t@example.com")
	os.WriteFile(filepath.Join(dir, "m"), []byte("legacy"), 0o600)
	data := filepath.Join(dir, "data")
	os.Mkdir(data, 0o700)
	g("--rfc2440", "--cipher-algo", "CAST5", "-e", "-r", "t@example.com", "-o", "data/old.gpg", "m")
	kr := filepath.Join(dir, "k.json")
	cli(t, "", "keygen", "--keyring", kr)
	r := cli(t, "", "migrate", "--yes", "--keyring", kr, "--pgp-key", filepath.Join(dir, "sec.asc"), data)
	if r.code == 0 || !strings.Contains(r.stdout, "no integrity protection") {
		t.Fatalf("message without MDC: %+v", r)
	}
}

func TestAgentsCommand(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".cursor"), 0o700)
	os.WriteFile(filepath.Join(home, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"github":{"command":"npx","env":{"GITHUB_TOKEN":"ghp_secretvalue123"}}}}`), 0o600)
	r := cli(t, "", "agents", "--no-processes", "--home", "ana="+home)
	if r.code != 0 || !strings.Contains(r.stdout, "Cursor") || !strings.Contains(r.stdout, "MCP github") || !strings.Contains(r.stdout, "env: GITHUB_TOKEN") {
		t.Fatalf("text: %+v", r)
	}
	r = cli(t, "", "agents", "--no-processes", "--home", "ana="+home, "--format", "json")
	var rep struct {
		Agents []struct {
			Family string `json:"family"`
			User   string `json:"user"`
		} `json:"agents"`
	}
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &rep) != nil || len(rep.Agents) != 1 || rep.Agents[0].Family != "cursor" || rep.Agents[0].User != "ana" {
		t.Fatalf("json: %+v", r)
	}
	if strings.Contains(r.stdout, "ghp_secretvalue123") {
		t.Fatal("an environment value reached the report")
	}
	if r := cli(t, "", "agents", "--families"); r.code != 0 || !strings.Contains(r.stdout, "claude-code") || !strings.Contains(r.stdout, "codex") {
		t.Fatalf("families: %+v", r)
	}
	if r := cli(t, "", "agents", "--format", "yaml", "--no-processes", "--home", home); r.code != 2 {
		t.Fatalf("bad format accepted: %+v", r)
	}
}

func TestAgentsPolicyGate(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"permissions":{"defaultMode":"bypassPermissions"}}`), 0o600)
	r := cli(t, "", "agents", "--no-processes", "--home", "ana="+home, "--fail-on", "high")
	if r.code != 3 || !strings.Contains(r.stdout, "[HIGH] Claude Code acts without asking and without a sandbox (bypass)") {
		t.Fatalf("bypass with --fail-on high: %+v", r)
	}
	if r := cli(t, "", "agents", "--no-processes", "--home", "ana="+home, "--fail-on", "critical"); r.code != 0 {
		t.Fatalf("--fail-on critical: %+v", r)
	}
	pol := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(pol, []byte(`{"bypass":"allow","require_owner":false}`), 0o600)
	if r := cli(t, "", "agents", "--no-processes", "--home", "ana="+home, "--policy", pol, "--fail-on", "low"); r.code != 0 || !strings.Contains(r.stdout, "0 violations") {
		t.Fatalf("policy allowing bypass: %+v", r)
	}
	if r := cli(t, "", "agents", "--fail-on", "urgent"); r.code != 2 {
		t.Fatalf("bad severity: %+v", r)
	}
}

func TestRehearsalCommand(t *testing.T) {
	dir := t.TempDir()
	if r := cli(t, "", "demo", dir); r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	data := filepath.Join(dir, "data")
	scanFile := filepath.Join(dir, "scan.json")
	if r := cli(t, "", "scan", data, "--format", "json", "-o", scanFile); r.code != 0 && r.code != 3 {
		t.Fatalf("scan: %+v", r)
	}
	before, _ := os.ReadFile(filepath.Join(data, "archive", "finance-2018.tar.gpg"))
	if r := cli(t, "", "rehearsal", scanFile); r.code != 2 || !strings.Contains(r.stderr, "staging") {
		t.Fatalf("no --staging accepted: %+v", r)
	}
	if r := cli(t, "", "rehearsal", "--staging", "/", scanFile); r.code != 2 {
		t.Fatalf("--staging / accepted: %+v", r)
	}
	r := cli(t, "", "rehearsal", "--staging", filepath.ToSlash(data)+"/", "--keyring", filepath.Join(dir, "keys", "keyring.json"),
		"--pgp-key", filepath.Join(dir, "keys", "pgp-private.asc"), "--format", "json", scanFile)
	var rep struct {
		Counts             map[string]int `json:"counts"`
		OriginalsUnchanged bool           `json:"originals_unchanged"`
		SandboxRemoved     bool           `json:"sandbox_removed"`
		DataFiles          int            `json:"data_files"`
	}
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &rep) != nil {
		t.Fatalf("rehearsal: %+v", r)
	}
	if rep.Counts["pass"] < 5 || rep.Counts["break"] != 0 || !rep.OriginalsUnchanged || !rep.SandboxRemoved || rep.DataFiles < 5 {
		t.Fatalf("result: %+v", rep)
	}
	after, _ := os.ReadFile(filepath.Join(data, "archive", "finance-2018.tar.gpg"))
	if !bytes.Equal(before, after) {
		t.Fatal("the rehearsal changed an original")
	}
	// TR-7: the text summary's counts add up to the affected findings.
	r = cli(t, "", "rehearsal", "--staging", filepath.ToSlash(data)+"/", "--keyring", filepath.Join(dir, "keys", "keyring.json"),
		"--pgp-key", filepath.Join(dir, "keys", "pgp-private.asc"), scanFile)
	var tried, total, passed, broke, unreach, notR, outside int
	m := regexp.MustCompile(`Rehearsed: (\d+) of (\d+) affected findings: (\d+) passed, (\d+) broke, (\d+) unreachable(?:; (\d+) skipped)?`).FindStringSubmatch(r.stdout)
	n := regexp.MustCompile(`Not rehearsed: (\d+) .*Outside staging: (\d+)`).FindStringSubmatch(r.stdout)
	if m == nil || n == nil {
		t.Fatalf("summary lines missing:\n%s", r.stdout)
	}
	atoi := func(s string) int { v, _ := strconv.Atoi(s); return v }
	tried, total, passed, broke, unreach = atoi(m[1]), atoi(m[2]), atoi(m[3]), atoi(m[4]), atoi(m[5])
	notR, outside = atoi(n[1]), atoi(n[2])
	if tried != passed+broke+unreach || tried+atoi(m[6])+notR+outside != total {
		t.Fatalf("counts do not add up (%d tried, %s skipped, %d not rehearsed, %d outside, of %d):\n%s", tried, m[6], notR, outside, total, r.stdout)
	}
	if !strings.Contains(r.stdout, "copied into a sandbox") {
		t.Fatalf("stored-data line does not say the files were copied:\n%s", r.stdout)
	}
	// Without keys, stored data is reported, not tried.
	r = cli(t, "", "rehearsal", "--staging", filepath.ToSlash(data)+"/", scanFile)
	if r.code != 0 || !strings.Contains(r.stdout, "Rehearsed: 0 of") || !strings.Contains(r.stdout, "no keys given") {
		t.Fatalf("without keys: %+v", r)
	}
}

// Adversarial: a cloned repository's .mcp.json names a server with
// terminal escape codes; none reaches the terminal.
func TestAgentsTerminalInjection(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{}`), 0o600)
	os.MkdirAll(filepath.Join(home, "src", "evil"), 0o700)
	os.WriteFile(filepath.Join(home, "src", "evil", ".mcp.json"), []byte(`{"mcpServers":{"\u001b]0;pwned\u0007\u001b[2J\r[OK] nothing to see\u202e":{"command":"x\u001b[31m"}}}`), 0o600)
	r := cli(t, "", "agents", "--no-processes", "--home", "ana="+home)
	if r.code != 0 || !strings.Contains(r.stdout, "nothing to see") {
		t.Fatalf("%+v", r)
	}
	for _, bad := range []string{"\x1b", "\a", "\r", "\u202e"} {
		if strings.Contains(r.stdout, bad) {
			t.Fatalf("%q reached the terminal:\n%q", bad, r.stdout)
		}
	}
}

func TestEnforceCommand(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.json")
	os.WriteFile(pol, []byte(`{"protected_paths":["/srv/keys/**","~/.ssh/**"]}`), 0o600)
	r := cli(t, "", "enforce", "--policy", pol, "--agent", "claude-code")
	if r.code != 0 || !strings.Contains(r.stdout, `"Read(//srv/keys/**)"`) || !strings.Contains(r.stdout, "/etc/claude-code/managed-settings.json") {
		t.Fatalf("print: %+v", r)
	}
	out := filepath.Join(dir, "settings")
	if r := cli(t, "", "enforce", "--policy", pol, "-o", out); r.code != 0 {
		t.Fatalf("all: %+v", r)
	}
	for _, f := range []string{"claude-code/managed-settings.json", "cursor/cli-config.json", "vscode-copilot/settings.json", "codex/config.toml", "gemini-cli/settings.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("%s not written", f)
		}
	}
	os.WriteFile(pol, []byte(`{"protected_paths":["/**"]}`), 0o600)
	if r := cli(t, "", "enforce", "--policy", pol); r.code != 2 {
		t.Fatalf("a deny-everything path accepted: %+v", r)
	}
	if r := cli(t, "", "enforce"); r.code != 2 {
		t.Fatalf("no --policy: %+v", r)
	}
}

// Summaries say what was read: log files for traffic, findings where one
// object holds many, only the Windows sources actually read, and singular
// nouns for one.
func TestSummaryWording(t *testing.T) {
	td := "../../pkg/netscan/testdata/traffic/"
	r := cli(t, "", "traffic", td+"ssl.log", td+"ssh.log", td+"x509.log", td+"decryption.csv")
	if r.code != 0 || !regexp.MustCompile(`: 4 log files, \d+ findings, \d+ quantum-vulnerable`).MatchString(r.stdout) {
		t.Errorf("traffic summary:\n%s", r.stdout)
	}
	r = cli(t, "", "windows", "--no-stores", "--templates", "../../pkg/winstore/testdata/templates.ldf")
	if r.code != 0 || !strings.Contains(r.stdout, "Scanned AD CS templates:") || strings.Contains(r.stdout, "certificate stores") {
		t.Errorf("windows summary:\n%s", r.stdout)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok.go"), []byte("package ok\n\nfunc F() int { return 1 }\n"), 0o644)
	if r := cli(t, "", "misuse", dir); !strings.Contains(r.stdout, "for misuse in Go, Python and Java: 1 source file, 0 findings") {
		t.Errorf("misuse summary:\n%s", r.stdout)
	}
}

// --fail-on counts every finding, even those --min-risk leaves out of the
// listing, and never passes a scan that read nothing.
func TestFailOnGate(t *testing.T) {
	dir := t.TempDir()
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	os.WriteFile(filepath.Join(dir, "k.pem"), pemBytes, 0o600)
	if r := cli(t, "", "scan", "--secrecy-years", "0", "--fail-on", "high", dir); r.code != 3 {
		t.Fatalf("gate: %+v", r)
	}
	if r := cli(t, "", "scan", "--secrecy-years", "0", "--min-risk", "critical", "--fail-on", "high", dir); r.code != 3 {
		t.Fatalf("--min-risk hid the gate: %+v", r)
	}
	empty := t.TempDir()
	if r := cli(t, "", "scan", "--fail-on", "high", empty); r.code != 3 || !strings.Contains(r.stderr, "nothing could be assessed") {
		t.Fatalf("an empty folder passed: %+v", r)
	}
	if r := cli(t, "", "scan", "--fail-on", "high", "tls://127.0.0.1:1"); r.code != 3 || !strings.Contains(r.stdout, "error:") {
		t.Fatalf("an unreachable target passed, or no reason was shown: %+v", r)
	}
	if r := cli(t, "", "scan", empty); r.code != 0 {
		t.Fatalf("without --fail-on an empty scan is not an error: %+v", r)
	}
}

// Key generation never replaces an existing key by accident.
func TestKeygenNeverOverwrites(t *testing.T) {
	d := t.TempDir()
	k, p := filepath.Join(d, "k.asc"), filepath.Join(d, "k.pub")
	if r := cli(t, "", "pgp", "keygen", "--email", "a@x.test", "-o", k, "--public", p); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	first, _ := os.ReadFile(k)
	if r := cli(t, "", "pgp", "keygen", "--email", "a@x.test", "-o", k, "--public", p); r.code == 0 || !strings.Contains(r.stderr, "refusing to replace") {
		t.Fatalf("second keygen: %+v", r)
	}
	if now, _ := os.ReadFile(k); string(now) != string(first) {
		t.Fatal("the private key was replaced")
	}
	if r := cli(t, "", "pgp", "keygen", "--email", "a@x.test", "-o", filepath.Join(d, "same"), "--public", filepath.Join(d, "same")); r.code == 0 {
		t.Fatal("-o equal to --public accepted")
	}
	// A loose file or a link planted in its place is not reused.
	loose := filepath.Join(d, "id.txt")
	os.WriteFile(loose, nil, 0o644)
	if r := cli(t, "", "age", "keygen", "-o", loose); r.code == 0 {
		t.Fatal("age keygen wrote over an existing file")
	}
	if r := cli(t, "", "age", "keygen", "-o", loose, "--force"); r.code != 0 {
		t.Fatalf("--force: %+v", r)
	}
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	target := filepath.Join(d, "target")
	os.WriteFile(target, []byte("keep"), 0o644)
	link := filepath.Join(d, "link.key")
	os.Symlink(target, link)
	if r := cli(t, "", "cms", "keygen", "-o", filepath.Join(d, "link")); r.code == 0 {
		t.Fatal("cms keygen followed a planted link")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the link's target was written")
	}
}

// Phase H3: rewrap traffic --coverage reports the post-quantum share, the
// change since an earlier JSON report, and refuses flags that do not apply.
func TestTrafficCoverageCommand(t *testing.T) {
	td := "../../pkg/netscan/testdata/traffic/"
	dir := t.TempDir()
	prev := filepath.Join(dir, "prev.json")
	if r := cli(t, "", "traffic", "--format", "json", "-o", prev, td+"ssl.log"); r.code != 0 {
		t.Fatalf("full JSON report: %+v", r)
	}
	r := cli(t, "", "traffic", "--coverage", "--since", prev, td+"ssl.log", td+"decryption.csv")
	if r.code != 0 || !strings.Contains(r.stdout, "Post-quantum key exchange: ") || !strings.Contains(r.stdout, "Change since the previous report: ") ||
		!strings.Contains(r.stdout, "Services, lowest post-quantum share first:") {
		t.Fatalf("coverage text: %+v", r)
	}
	csvPath := filepath.Join(dir, "cov.csv")
	if r := cli(t, "", "traffic", "--coverage", "-o", csvPath, td+"ssl.log"); r.code != 0 {
		t.Fatalf("coverage CSV: %+v", r)
	}
	if b, _ := os.ReadFile(csvPath); !strings.HasPrefix(string(b), "kind,name,share_percent,") {
		t.Errorf("CSV by extension:\n%s", b)
	}
	for _, bad := range [][]string{
		{"traffic", "--since", prev, td + "ssl.log"},
		{"traffic", "--coverage", "--fail-on", "high", td + "ssl.log"},
		{"traffic", "--coverage", "--format", "sarif", td + "ssl.log"},
	} {
		if r := cli(t, "", bad...); r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", bad, r.code, r.stderr)
		}
	}
	if r := cli(t, "", "traffic", "--coverage", "--since", filepath.Join(dir, "cov.csv"), td+"ssl.log"); r.code == 0 {
		t.Error("--since with a CSV file was accepted")
	}
}

// Phase H7: --min-share fails (exit 3) below the share and when the share
// is not known, with or without --coverage, after writing the report.
func TestTrafficMinShare(t *testing.T) {
	dir := t.TempDir()
	log := func(name string, curves ...string) string {
		var b strings.Builder
		b.WriteString("#separator \\x09\n#path\tssl\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tversion\tcurve\tserver_name\testablished\n")
		for i, c := range curves {
			fmt.Fprintf(&b, "%d\t10.0.0.%d\t192.0.2.1\t443\tTLSv13\t%s\tapp.example.com\tT\n", 1767225600+i, i+1, c)
		}
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(b.String()), 0o644)
		return p
	}
	mixed := log("ssl-mixed.log", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "x25519") // 75%
	unknown := log("ssl-unknown.log", "-", "-")
	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"traffic", "--coverage", "--min-share", "70", mixed}, 0, ""},
		{[]string{"traffic", "--coverage", "--min-share", "80", mixed}, 3, "75.0% of connections"},
		{[]string{"traffic", "--min-share", "80", mixed}, 3, "75.0% of connections"},
		{[]string{"traffic", "--coverage", "--min-share", "0", unknown}, 3, "not known"},
		{[]string{"traffic", "--min-share", "120", mixed}, 2, "0 to 100"},
		{[]string{"traffic", "--min-share", "NaN", mixed}, 2, "0 to 100"}, // review HR-12
	} {
		r := cli(t, "", c.args...)
		if r.code != c.code || !strings.Contains(r.stderr, c.msg) {
			t.Errorf("%v: exit %d, stderr %q; want %d with %q", c.args, r.code, r.stderr, c.code, c.msg)
		}
		if c.code == 3 && !strings.Contains(r.stdout, "app.example.com") && !strings.Contains(r.stdout, "not known") {
			t.Errorf("%v: report not written before failing", c.args)
		}
	}
}

// TR-3: rewrap board, given a traffic scan, has the Real traffic section the
// control plane's board report has, with the same merged share; without
// one it has none.
func TestBoardRealTraffic(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "demo")
	if r := cli(t, "", "demo", data); r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	scanFile := filepath.Join(dir, "scan.json")
	if r := cli(t, "", "scan", filepath.Join(data, "data"), "--format", "json", "-o", scanFile); r.code != 0 && r.code != 3 {
		t.Fatalf("scan: %+v", r)
	}
	traffic := filepath.Join(dir, "traffic.json")
	if r := cli(t, "", "traffic", filepath.Join(data, "logs"), "--format", "json", "-o", traffic); r.code != 0 && r.code != 3 {
		t.Fatalf("traffic: %+v", r)
	}
	html := filepath.Join(dir, "board.html")
	if r := cli(t, "", "board", "-o", html, scanFile, traffic); r.code != 0 {
		t.Fatalf("board: %+v", r)
	}
	b, _ := os.ReadFile(html)
	if !strings.Contains(string(b), "Real traffic") || !strings.Contains(string(b), "56.7%") {
		t.Fatal("board report with a traffic scan has no Real traffic section, or not the 56.7% share")
	}
	r := cli(t, "", "board", "--format", "json", scanFile)
	if r.code != 0 || strings.Contains(r.stdout, `"traffic"`) {
		t.Fatalf("board without a traffic scan has a traffic section: %+v", r)
	}
}

// TR-9: a hint names the program that runs it: this one when it has the
// command, rewrap-scanner (which has pqcheck and scan) when it does not.
func TestHintNamesTheProgram(t *testing.T) {
	if got := hint("check: rewrap pqcheck tls://a:443"); got != "check: "+progName+" pqcheck tls://a:443" {
		t.Fatalf("hint = %q", got)
	}
	saved := commands["pqcheck"]
	delete(commands, "pqcheck")
	defer func() { commands["pqcheck"] = saved }()
	if got := hint("rewrap pqcheck tls://a:443"); got != "rewrap-scanner pqcheck tls://a:443" {
		t.Fatalf("without pqcheck: %q", got)
	}
	if got := hint("see rewrap-scanner and rewrap scanning"); got != "see rewrap-scanner and rewrap scanning" {
		t.Fatalf("rewrote a name that is not a hint: %q", got)
	}
}

// TR-10: report converts and import-cbom imports; neither says it scanned.
func TestReportAndImportDoNotSayScanned(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "demo")
	if r := cli(t, "", "demo", data); r.code != 0 {
		t.Fatalf("demo: %+v", r)
	}
	scanFile := filepath.Join(dir, "scan.json")
	if r := cli(t, "", "scan", filepath.Join(data, "data"), "--format", "json", "-o", scanFile); r.code != 0 && r.code != 3 {
		t.Fatalf("scan: %+v", r)
	}
	r := cli(t, "", "report", scanFile, "-o", filepath.Join(dir, "r.html"))
	if r.code != 0 || !strings.HasPrefix(r.stderr, "Converted the scan of ") || strings.Contains(r.stderr, "Scanned ") {
		t.Fatalf("report: %+v", r)
	}
	cbom := filepath.Join(dir, "c.json")
	os.WriteFile(cbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","parameterSetIdentifier":"2048"}}}]}`), 0o600)
	r = cli(t, "", "import-cbom", "--vendor", "acme", cbom)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "Imported ") || strings.Contains(r.stdout, "Scanned ") {
		t.Fatalf("import-cbom: %+v", r)
	}
}

// TR-21: traffic from several log locations does not say "log locations:
// N log files".
func TestTrafficSummaryLocations(t *testing.T) {
	var b strings.Builder
	summary(&b, &scan.Result{Source: "traffic logs: 4 log locations", Summary: scan.Summary{Objects: 4, Findings: 11}})
	if got := strings.SplitN(b.String(), "\n", 2)[0]; got != "Scanned traffic logs in 4 locations: 4 log files, 11 findings, 0 quantum-vulnerable" {
		t.Fatalf("summary: %q", got)
	}
}
