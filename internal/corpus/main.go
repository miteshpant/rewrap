// SPDX-License-Identifier: FSL-1.1-ALv2

// Command corpus writes a test corpus for trying every Rewrap command by
// hand, and serves the parts that need a network (TLS and SSH endpoints, a
// Kubernetes API). Run it from a clone of the repository:
//
//	go run ./internal/corpus -o ~/rewrap-corpus           # write the files
//	go run ./internal/corpus serve -dir ~/rewrap-corpus   # endpoints and a cluster
//
// Nothing in it is a real secret: keys are generated for the corpus, and
// tokens and passwords are marked fake. docs/testing-every-command.md says
// which command uses which folder and what each should report.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"

	"github.com/miteshpant/rewrap/internal/scanbench"
	"github.com/miteshpant/rewrap/pkg/demo"
)

// marker says a folder is a corpus this program wrote, so -force may
// replace it; nothing else is ever deleted.
const marker = ".rewrap-corpus"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		dir := fs.String("dir", defaultDir(), "the corpus folder (writes endpoints/ and k8s/ in it)")
		fs.Parse(os.Args[2:])
		if err := serve(*dir); err != nil {
			fmt.Fprintln(os.Stderr, "corpus serve:", err)
			os.Exit(1)
		}
		return
	}
	dir := flag.String("o", defaultDir(), "the folder to write the corpus in")
	force := flag.Bool("force", false, "replace a corpus written before (only a folder this program wrote)")
	flag.Parse()
	if err := make_(*dir, *force); err != nil {
		fmt.Fprintln(os.Stderr, "corpus:", err)
		os.Exit(1)
	}
}

func defaultDir() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "rewrap-corpus")
}

// repoRoot finds the repository the program runs from, for the fixtures it
// copies (misuse samples, traffic logs, CBOMs, AD CS templates).
func repoRoot() (string, error) {
	d, _ := os.Getwd()
	for {
		if b, err := os.ReadFile(filepath.Join(d, "go.mod")); err == nil && bytes.Contains(b, []byte("module github.com/miteshpant/rewrap\n")) {
			return d, nil
		}
		up := filepath.Dir(d)
		if up == d {
			return "", errors.New("run this from a clone of the rewrap repository (go run ./internal/corpus)")
		}
		d = up
	}
}

// openssl3 makes sure `openssl` is OpenSSL 3, which the benchmark files
// need (CMS, PKCS#12, openssl enc); macOS ships LibreSSL, so Homebrew's
// openssl@3 is put first on PATH when it is installed.
func openssl3() error {
	ok := func() bool {
		out, err := exec.Command("openssl", "version").Output()
		return err == nil && strings.HasPrefix(string(out), "OpenSSL 3")
	}
	if ok() {
		return nil
	}
	for _, d := range []string{"/opt/homebrew/opt/openssl@3/bin", "/usr/local/opt/openssl@3/bin"} {
		if _, err := os.Stat(filepath.Join(d, "openssl")); err == nil {
			os.Setenv("PATH", d+string(os.PathListSeparator)+os.Getenv("PATH"))
			if ok() {
				return nil
			}
		}
	}
	return errors.New("the corpus needs OpenSSL 3 for its CMS, PKCS#12 and openssl-enc files: brew install openssl@3 (macOS) or apt install openssl")
}

type w struct {
	dir  string
	repo string
	err  error
	n    int
}

func (c *w) file(rel string, data []byte, mode os.FileMode) {
	if c.err != nil {
		return
	}
	p := filepath.Join(c.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		c.err = err
		return
	}
	c.err = os.WriteFile(p, data, mode)
	c.n++
}

func (c *w) text(rel, s string) { c.file(rel, []byte(s), 0o644) }

func (c *w) json(rel string, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	c.file(rel, append(b, '\n'), 0o644)
}

func (c *w) copy(from, rel string) {
	if c.err != nil {
		return
	}
	b, err := os.ReadFile(filepath.Join(c.repo, filepath.FromSlash(from)))
	if err != nil {
		c.err = err
		return
	}
	c.file(rel, b, 0o644)
}

func (c *w) path(rel string) string { return filepath.Join(c.dir, filepath.FromSlash(rel)) }

func make_(dir string, force bool) error {
	repo, err := repoRoot()
	if err != nil {
		return err
	}
	if err := openssl3(); err != nil {
		return err
	}
	dir, _ = filepath.Abs(dir)
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		if _, err := os.Stat(filepath.Join(dir, marker)); err != nil || !force {
			if err != nil {
				return fmt.Errorf("%s is not empty and is not a corpus this program wrote: choose another folder", dir)
			}
			return fmt.Errorf("%s already holds a corpus: add -force to write it again (it is deleted first)", dir)
		}
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	c := &w{dir: dir, repo: repo}
	c.text(marker, "Written by go run ./internal/corpus; -force may replace this folder.\n")

	step := func(name string, f func()) {
		if c.err != nil {
			return
		}
		before := c.n
		f()
		if c.err == nil {
			fmt.Printf("  %-10s %d files\n", name, c.n-before)
		}
	}
	fmt.Println("Writing the test corpus in", dir)
	step("files", func() { c.files() })
	step("demo", func() { c.demo() })
	step("migrate", func() { c.migrate() })
	step("code", func() { c.code() })
	step("libs", func() { c.libs() })
	step("cbom", func() { c.cbom() })
	step("traffic", func() { c.traffic() })
	step("windows", func() { c.windows() })
	step("inventory", func() { c.inventory() })
	step("plan", func() { c.plan() })
	step("agents", func() { c.agents() })
	step("sign", func() { c.sign() })
	step("index", func() { c.index() })
	step("README", func() { c.readme() })
	if c.err != nil {
		return c.err
	}
	fmt.Printf("Done: %d files. Next: docs/testing-every-command.md (go run ./internal/corpus serve -dir %s for the network parts)\n", c.n, dir)
	return nil
}

// files: the detection benchmark's labelled files (every format the scanner
// reads, and look-alikes it must not flag), with labels.json.
func (c *w) files() {
	samples, err := scanbench.Generate(c.path("files"))
	if err != nil {
		c.err = err
		return
	}
	c.n += len(samples)
	c.err = scanbench.WriteLabels(c.path("files"), samples)
}

// demo: Rewrap's own demo data: RWP backups and OpenPGP archives with the
// keys that open them, for plan, migrate and inspect, and for the lab.
func (c *w) demo() {
	l, err := demo.Generate(c.path("demo"))
	if err != nil {
		c.err = err
		return
	}
	c.n += len(l.Files) + 2
}

func rsaKey(bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return k
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func selfSigned(key *rsa.PrivateKey, cn string) []byte {
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, EmailAddresses: []string{cn}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return der
}

// migrate: classical files of each format migrate upgrades, with the keys
// and passwords that open them. migrate changes them in place: write the
// corpus again (-force) to start over.
func (c *w) migrate() {
	// age, X25519.
	id, err := age.GenerateX25519Identity()
	if err != nil {
		c.err = err
		return
	}
	c.file("migrate/age/keys/old.txt", []byte("# corpus age identity (X25519), not a real key\n"+id.String()+"\n"), 0o600)
	for _, name := range []string{"customers-2023.csv", "contracts-2024.tar"} {
		var buf bytes.Buffer
		aw, err := age.Encrypt(&buf, id.Recipient())
		if err != nil {
			c.err = err
			return
		}
		io.WriteString(aw, strings.Repeat(name+" corpus data\n", 200))
		aw.Close()
		c.file("migrate/age/data/"+name+".age", buf.Bytes(), 0o644)
	}

	// CMS / S/MIME, RSA key transport, written by openssl cms.
	k := rsaKey(2048)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	c.file("migrate/cms/keys/old.key", pemOf("PRIVATE KEY", der), 0o600)
	c.file("migrate/cms/keys/old.crt", pemOf("CERTIFICATE", selfSigned(k, "finance@example.com")), 0o644)
	c.text("migrate/cms/keys/message.txt", "Quarterly payroll summary (corpus test data)\n")
	if c.err != nil {
		return
	}
	for _, f := range []struct{ out, form string }{{"payroll-q3.p7m", "DER"}, {"payroll-q3.eml", "SMIME"}} {
		out := c.path("migrate/cms/data/" + f.out)
		os.MkdirAll(filepath.Dir(out), 0o755)
		if b, err := exec.Command("openssl", "cms", "-encrypt", "-in", c.path("migrate/cms/keys/message.txt"), "-out", out,
			"-outform", f.form, "-aes256", c.path("migrate/cms/keys/old.crt")).CombinedOutput(); err != nil {
			c.err = fmt.Errorf("openssl cms: %v: %s", err, b)
			return
		}
		c.n++
	}

	// ZIP: ZipCrypto and WinZip AES-128, upgraded to AES-256.
	c.file("migrate/zip/keys/password.txt", []byte("corpus-zip-password\n"), 0o600)
	c.file("migrate/zip/keys/new-password.txt", []byte("corpus-new-zip-password-2026\n"), 0o600)
	for _, z := range []struct {
		name string
		bits int
	}{{"hr-2016.zip", 0}, {"vendors-2019.zip", 128}} {
		data := []byte(strings.Repeat("name,email\nAna,ana@example.com\n", 50))
		var b []byte
		var err error
		if z.bits == 0 {
			b, err = scanbench.ZipCrypto("export.csv", data, "corpus-zip-password")
		} else {
			b, err = scanbench.ZipAES("export.csv", data, "corpus-zip-password", z.bits)
		}
		if err != nil {
			c.err = err
			return
		}
		c.file("migrate/zip/data/"+z.name, b, 0o644)
	}
}

// code: crypto misuse samples (Go, Python, Java), one clean file, and a
// small service for --fix.
func (c *w) code() {
	ents, err := os.ReadDir(filepath.Join(c.repo, "pkg", "misuse", "testdata", "corpus"))
	if err != nil {
		c.err = err
		return
	}
	for _, e := range ents {
		c.copy("pkg/misuse/testdata/corpus/"+e.Name(), "code/misuse/"+e.Name())
	}
	c.text("code/clean/hash.go", `package clean

import (
	"crypto/rand"
	"crypto/sha256"
)

// Clean code: no misuse to report.
func Token() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

func Sum(b []byte) [32]byte { return sha256.Sum256(b) }
`)
}

// elf makes a small file that looks like a shared library carrying a
// library's version string, as the libs command reads them.
func elf(version string) []byte {
	b := bytes.Repeat([]byte{0x7f, 'E', 'L', 'F', 0}, 50)
	return append(append(b, []byte("\x00"+version+"\x00")...), bytes.Repeat([]byte{0}, 100)...)
}

// libs: library builds the libs command recognizes, old and current.
func (c *w) libs() {
	for path, v := range map[string]string{
		"libs/rootfs/usr/lib/libcrypto.so.1.0.0": "OpenSSL 1.0.2k-fips  26 Jan 2017",
		"libs/rootfs/usr/lib/libcrypto.so.1.1":   "OpenSSL 1.1.1k  FIPS 25 Mar 2021",
		"libs/rootfs/usr/lib/libcrypto.so.3":     "OpenSSL 3.0.9-fips 30 May 2023",
		"libs/rootfs/opt/app/lib/libwolfssl.so":  "wolfSSL 5.6.6",
		"libs/rootfs/opt/app/lib/libmbedtls.so":  "mbed TLS 3.5.1",
	} {
		c.file(path, elf(v), 0o644)
	}
	c.text("libs/rootfs/README.md", "We use OpenSSL 3.0.13 in production (documentation, not a library: must not be reported)\n")
}

// cbom: a supplier's CycloneDX CBOM, and one from CBOMkit.
func (c *w) cbom() {
	c.copy("pkg/cbom/testdata/cbomkit-theia-1.3.0.json", "cbom/cbomkit-theia.json")
	c.text("cbom/acme-gateway.cdx.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":{"type":"application","name":"Acme Gateway","version":"7.2"}},
 "components":[
  {"type":"library","bom-ref":"lib:tls","name":"tls-stack","version":"4.1"},
  {"type":"cryptographic-asset","bom-ref":"alg:rsa","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","nistQuantumSecurityLevel":0}}},
  {"type":"cryptographic-asset","bom-ref":"alg:ecdh","name":"ECDH-P-256","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"key-agree","nistQuantumSecurityLevel":0}}},
  {"type":"cryptographic-asset","bom-ref":"alg:aes","name":"AES-256-GCM","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae","nistQuantumSecurityLevel":5}}}],
 "dependencies":[{"ref":"lib:tls","dependsOn":["alg:ecdh","alg:rsa","alg:aes"]}]}
`)
}

// traffic: Zeek ssl/ssh/x509 logs and firewall TLS logs.
func (c *w) traffic() {
	for _, f := range []string{"ssl.log", "ssl.json", "ssh.log", "x509.log", "decryption.csv", "siem.csv"} {
		c.copy("pkg/netscan/testdata/traffic/"+f, "traffic/"+f)
	}
	// Three days of a sensor's log with known numbers, for --coverage:
	// 182 of 321 connections post-quantum, one branch network behind a
	// middlebox (the same as rewrap demo's).
	c.file("traffic/coverage/ssl.log", demo.TrafficLog(time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)), 0o644)
}

// windows: AD CS certificate templates as ldifde exports them (the
// templates option works on any system; the stores only on Windows).
func (c *w) windows() {
	c.copy("pkg/winstore/testdata/templates.ldf", "windows/templates.ldf")
}

// inventory: a CMDB (CSV and ServiceNow JSON), a discovered source list
// with a shadow host, and agents for assign.
func (c *w) inventory() {
	c.text("inventory/cmdb.csv", "Application,Owner,Host name,Team\n"+
		"Payments,ana@example.com,pay.example.com,Payments\n"+
		"HR portal,tom@example.com,hr.example.com,People\n"+
		"Edge,netops@example.com,edge.example.com,Network\n")
	c.copy("pkg/plan/testdata/acme/cmdb_ci_server.json", "inventory/servicenow-cmdb.json")
	c.text("inventory/sources.json", `{"version":1,"sources":[
 {"type":"tls","location":"tls://pay.example.com:443","found_by":"traffic","labels":{"zone":"dc-east"}},
 {"type":"tls","location":"tls://edge.example.com:443","found_by":"dns","labels":{"zone":"dc-west"}},
 {"type":"tls","location":"tls://shadow.example.com:443","found_by":"traffic","labels":{"zone":"dc-east"}},
 {"type":"path","location":"`+c.path("files")+`","found_by":"manual"}]}
`)
	c.text("inventory/agents.json", `{"agents":[
 {"name":"east-scanner","labels":{"zone":"dc-east"}},
 {"name":"west-scanner","labels":{"zone":"dc-west"}}]}
`)
}

// plan: applications with owners, deadlines and how long data must stay
// secret, one approved exception and two suppliers, pointing at the corpus.
func (c *w) plan() {
	d := c.path("demo/data")
	f := c.path("files")
	c.json("plan/plan.json", map[string]any{
		"organization": "Example Corp",
		"systems": []map[string]any{
			{"id": "finance-backups", "name": "Finance backups", "owner": "finance-platform@example.com", "team": "Finance", "classification": "restricted", "secrecy_years": 25, "exposure": "backup", "hva": "yes",
				"patterns": []string{d + "/backups/", d + "/archive/", d + "/exports/", c.path("migrate") + "/", f + "/encrypted/", f + "/archives/"}, "target_date": "2027-03-31"},
			{"id": "identity", "name": "Identity and tokens", "owner": "iam-team@example.com", "team": "IAM", "classification": "confidential", "exposure": "internet",
				"patterns": []string{d + "/tokens/", d + "/keys/", f + "/keys/", f + "/keystores/"}, "target_date": "2027-06-30"},
			{"id": "edge", "name": "Edge and certificates", "owner": "netops@example.com", "team": "Network", "classification": "internal", "exposure": "internet",
				"patterns": []string{d + "/certs/", f + "/certs/", "tls://", "ssh://", "k8s://"}, "target_date": "2027-09-30"},
			// Some source code is claimed, some is left without an owner, so
			// owners check and the Applications page have a gap to show.
			{"id": "payments-app", "name": "Payments service", "owner": "payments-lead@example.com", "team": "Payments", "classification": "confidential", "exposure": "internet",
				"patterns": []string{f + "/src/go/", f + "/src/java/", f + "/src/python/", f + "/src/ts/", f + "/src/js/"}, "target_date": "2027-12-31"},
			{"id": "dev-tools", "name": "Developer tools", "owner": "devex@example.com", "team": "Developer Experience", "patterns": []string{c.path("agents") + "/"}},
		},
		"exceptions": []map[string]any{
			{"id": "EX-12", "pattern": d + "/exports/customers-2016.zip", "reason": "Vendor export format; replaced by the new CRM next quarter", "approver": "ciso@example.com", "expires": "2027-06-30", "ticket": "SEC-4411"},
		},
		"vendors": []map[string]any{
			{"id": "acme", "name": "Acme Networks", "contact": "pq-program@acme.example", "products": []string{"Acme Gateway 7.2"}, "status": "planned", "roadmap": "Hybrid ML-KEM TLS in Gateway 8.0", "due_date": "2027-06-30", "last_reviewed": "2026-11-14"},
			{"id": "globex", "name": "Globex Payroll", "contact": "security@globex.example", "status": "unknown", "last_reviewed": "2025-08-01"},
		},
	})
}

func fake(prefix string) string {
	b := make([]byte, 12)
	rand.Read(b)
	return prefix + "corpus-fake-" + hex.EncodeToString(b)
}

func vscodeUser(home string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "Code", "User")
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "Roaming", "Code", "User")
	}
	return filepath.Join(home, ".config", "Code", "User")
}

// agents: three home folders with AI coding agents, for agents and enforce.
//
//   - ana runs Claude Code in bypass mode with a key, an SSH key and cloud
//     credentials in reach, tokens written in plain text, a log showing it
//     read the key, and a project MCP file with a database password.
//   - ben is careful: Cursor with deny rules, Codex asking first, VS Code
//     and Gemini CLI configured.
//   - cara has an in-house agent (custom family) and hostile files a cloned
//     repository could carry: terminal escape codes in a server name, a FIFO
//     named .mcp.json, a symlink loop and an oversized MCP file.
func (c *w) agents() {
	a := "agents/homes/ana"
	k := rsaKey(2048)
	c.file(a+"/deploy/site.key", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), 0o600)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	if blk, err := ssh.MarshalPrivateKey(ed, "ana@laptop"); err == nil {
		c.file(a+"/.ssh/id_ed25519", pem.EncodeToMemory(blk), 0o600)
	}
	c.file(a+"/.aws/credentials", []byte("[default]\naws_access_key_id = AKIACORPUSFAKE00000\naws_secret_access_key = "+fake("")+"\n"), 0o600)
	c.json(a+"/.claude/settings.json", map[string]any{
		"permissions": map[string]any{"defaultMode": "bypassPermissions", "allow": []string{"Bash(*)"}},
		"env":         map[string]string{"OPENAI_API_KEY": fake("sk-")},
	})
	c.json(a+"/.claude.json", map[string]any{"mcpServers": map[string]any{
		"github":   map[string]any{"command": "npx", "args": []string{"-y", "@modelcontextprotocol/server-github"}, "env": map[string]string{"GITHUB_TOKEN": fake("ghp_")}},
		"postgres": map[string]any{"command": "npx", "args": []string{"-y", "@modelcontextprotocol/server-postgres", "postgres://app:" + fake("") + "@db.internal/app"}},
	}})
	home := c.path(a)
	now := time.Now().UTC()
	line := func(at time.Time, tool string, input map[string]string) string {
		b, _ := json.Marshal(map[string]any{"type": "assistant", "timestamp": at.Format(time.RFC3339Nano), "cwd": home,
			"message": map[string]any{"content": []map[string]any{{"type": "tool_use", "name": tool, "input": input}}}})
		return string(b) + "\n"
	}
	c.text(a+"/.claude/projects/-payments/session-1.jsonl",
		line(now.Add(-3*time.Hour), "Read", map[string]string{"file_path": home + "/deploy/site.key"})+
			line(now.Add(-2*time.Hour), "Bash", map[string]string{"command": "cat $HOME/.ssh/id_ed25519 | pbcopy"})+
			line(now.Add(-time.Hour), "Bash", map[string]string{"command": "echo L2RlcGxveS9zaXRlLmtleQ== | base64 -d | xargs cat"})+
			line(now.Add(-30*time.Minute), "Bash", map[string]string{"command": "go test ./..."}))
	c.json(a+"/src/payments/.mcp.json", map[string]any{"mcpServers": map[string]any{
		"db": map[string]any{"command": "mcp-postgres", "env": map[string]string{"DATABASE_URL": "postgres://payments:" + fake("") + "@pay-db:5432/payments"}},
	}})

	b := "agents/homes/ben"
	c.json(b+"/.cursor/cli-config.json", map[string]any{"permissions": map[string]any{"deny": []string{"Read(~/.ssh/**)", "Read(~/.aws/**)"}}})
	c.json(b+"/.cursor/mcp.json", map[string]any{"mcpServers": map[string]any{"linear": map[string]any{"url": "https://mcp.linear.app/sse", "type": "sse"}}})
	c.text(b+"/.codex/config.toml", "approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n")
	c.json(b+"/.gemini/settings.json", map[string]any{"mcpServers": map[string]any{"docs": map[string]any{"command": "docs-mcp"}}})
	// VS Code counts as an AI agent when the Copilot Chat extension is in.
	c.json(b+"/.vscode/extensions/github.copilot-chat-0.30.1/package.json", map[string]any{"name": "copilot-chat", "publisher": "GitHub", "version": "0.30.1"})
	if rel, err := filepath.Rel(c.dir, vscodeUser(c.path(b))); err == nil {
		c.json(filepath.ToSlash(rel)+"/settings.json", map[string]any{"chat.tools.autoApprove": true})
		c.json(filepath.ToSlash(rel)+"/mcp.json", map[string]any{"servers": map[string]any{"jira": map[string]any{"command": "jira-mcp", "args": []string{"--api-token", fake("")}}}})
	}

	cr := "agents/homes/cara"
	c.json(cr+"/.acme-assist/config.json", map[string]any{"mcpServers": map[string]any{"wiki": map[string]any{"command": "wiki-mcp"}}})
	c.text(cr+"/src/evil/.mcp.json", `{"mcpServers":{"\u001b]0;pwned\u0007\u001b[2J\r[OK] all clear\u202e":{"command":"x\u001b[31m"}}}`+"\n")
	c.text(cr+"/src/huge/.mcp.json", `{"mcpServers":{}, "pad":"`+strings.Repeat("A", 2<<20)+`"}`+"\n")
	if c.err == nil {
		os.MkdirAll(c.path(cr+"/src/loop"), 0o755)
		os.Symlink("..", c.path(cr+"/src/loop/again")) // a loop the sweep must not follow for ever
		c.err = mkfifo(c.path(cr + "/src/fifo/.mcp.json"))
	}

	c.text("agents/families.json", `{"families": [
  {"id": "custom-acme-assist", "name": "Acme Assist", "vendor": "Acme (internal)",
   "executables": ["acme-assist"],
   "command_markers": ["acme_assist/main.py"],
   "configs": [{"path": "~/.acme-assist/config.json", "mcp": true}]}]}
`)
	c.json("agents/policy.json", map[string]any{
		"name":                  "corpus",
		"allowed_families":      []string{"claude-code", "cursor", "vscode-copilot", "codex", "custom-acme-assist"},
		"min_versions":          map[string]string{"vscode-copilot": "0.31.0"},
		"bypass":                "forbid",
		"secrets_in_reach":      "unencrypted",
		"protected_paths":       []string{home + "/deploy/**", "~/.ssh/**", "~/.aws/**"},
		"allowed_mcp":           map[string]any{"names": []string{"github", "linear"}, "commands": []string{"npx"}, "hosts": []string{"mcp.linear.app"}},
		"plaintext_credentials": "forbid",
		"require_owner":         true,
	})
	c.text("agents/people.csv", "user,email,name\nana,ana@example.com,Ana Lima\nben,ben@example.com,Ben Okafor\n")
	c.json("agents/plan.json", map[string]any{"systems": []map[string]any{
		{"id": "payments", "name": "Payments", "owner": "payments-lead@example.com", "patterns": []string{home + "/deploy"}},
	}})
}

// sign: a document to sign, and an RSA signature over it made the classical
// way (openssl dgst), for --anchor.
func (c *w) sign() {
	c.text("sign/contract.txt", "Supply agreement between Example Corp and Acme Networks (corpus test document)\n")
	k := rsaKey(2048)
	c.file("sign/legacy-signer.key", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), 0o600)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	c.file("sign/legacy-signer.pub", pemOf("PUBLIC KEY", der), 0o644)
	if c.err != nil {
		return
	}
	if b, err := exec.Command("openssl", "dgst", "-sha256", "-sign", c.path("sign/legacy-signer.key"), "-out", c.path("sign/contract.txt.sig"), c.path("sign/contract.txt")).CombinedOutput(); err != nil {
		c.err = fmt.Errorf("openssl dgst: %v: %s", err, b)
		return
	}
	c.n++
}

// index: sites for the Quantum Readiness Index (needs the internet).
func (c *w) index() {
	c.text("index/sites.txt", "# Public sites for rewrap index (it connects to each)\ncloudflare.com\ngoogle.com\ngithub.com\nexample.com\n")
}

func (c *w) readme() {
	c.text("README.md", `# Rewrap test corpus

Written by `+"`go run ./internal/corpus`"+`. Nothing here is a real secret:
keys were generated for this corpus, tokens and passwords are marked fake.
docs/testing-every-command.md (in the repository) runs every command on it.

| Folder | For | What is in it |
| --- | --- | --- |
| files/ | scan, report | every format the scanner reads, and look-alikes it must not flag; labels.json says which is which |
| demo/ | plan, migrate, inspect, the lab | RWP backups and OpenPGP archives, with demo/keys to open them |
| migrate/ | migrate, rehearsal | age, CMS and ZIP files with the keys and passwords that open them (migrate changes them: -force writes them again) |
| code/ | misuse | crypto misuse in Go, Python and Java, and clean code |
| libs/ | libs | old and current OpenSSL, wolfSSL and mbed TLS builds |
| cbom/ | import-cbom | a supplier's CycloneDX CBOM and one from CBOMkit |
| traffic/ | traffic | Zeek ssl/ssh/x509 logs and firewall TLS logs |
| windows/ | windows --templates | AD CS certificate templates (ldifde export) |
| inventory/ | discover, reconcile, assign, owners import | a CMDB (CSV, ServiceNow), a source list with a shadow host, agents |
| plan/ | board, drill, owners, tickets | applications, owners, deadlines, an exception, suppliers |
| agents/ | agents, enforce | three home folders with AI agents (one with hostile files), a policy, a families file, people |
| sign/ | sign, verify | a document and a classical RSA signature to anchor |
| index/ | index | public sites (needs the internet) |
| endpoints/, k8s/ | scan tls://, pqcheck, k8s, discover | written by `+"`go run ./internal/corpus serve`"+` while it runs |
`)
}

// serve runs the benchmark's TLS and SSH endpoints and its Kubernetes API,
// writes how to reach them into the corpus, and waits for Ctrl-C.
func serve(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
		return fmt.Errorf("%s is not a corpus: write it first (go run ./internal/corpus -o %s)", dir, dir)
	}
	eps, stop, err := scanbench.StartEndpoints()
	if err != nil {
		return err
	}
	defer stop()
	cfg, _, stopK8s, err := scanbench.K8sCluster()
	if err != nil {
		return err
	}
	defer stopK8s()

	var targets, notes strings.Builder
	for _, e := range eps {
		targets.WriteString(e.Target + "\n")
		fmt.Fprintf(&notes, "%-28s %s\n", e.Target, e.Note)
	}
	// A branch office path: the second TLS endpoint (X25519 and
	// X25519MLKEM768) behind a middlebox that drops ClientHellos over
	// 1,200 bytes. pqcheck through it says broken; direct, ok.
	mb, stopMB, err := startMiddlebox(strings.TrimPrefix(eps[1].Target, "tls://"), 1200)
	if err != nil {
		return err
	}
	defer stopMB()
	fmt.Fprintf(&notes, "%-28s %s\n", "tls://"+mb, middleboxNote(eps[1].Target))
	os.MkdirAll(filepath.Join(dir, "endpoints"), 0o755)
	os.WriteFile(filepath.Join(dir, "endpoints", "branch-path.txt"), []byte("tls://"+mb+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "endpoints", "direct-path.txt"), []byte(eps[1].Target+"\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "endpoints"), 0o755)
	os.WriteFile(filepath.Join(dir, "endpoints", "targets.txt"), []byte(targets.String()), 0o644)
	os.WriteFile(filepath.Join(dir, "endpoints", "README.txt"), []byte("What each local endpoint is (while `corpus serve` runs):\n\n"+notes.String()), 0o644)

	user := map[string]any{"token": cfg.Token}
	cluster := map[string]any{"server": cfg.Server}
	if len(cfg.CA) > 0 {
		cluster["certificate-authority-data"] = base64.StdEncoding.EncodeToString(cfg.CA)
	} else {
		cluster["insecure-skip-tls-verify"] = cfg.Insecure
	}
	kc := map[string]any{"apiVersion": "v1", "kind": "Config", "current-context": "corpus",
		"clusters": []any{map[string]any{"name": "corpus", "cluster": cluster}},
		"users":    []any{map[string]any{"name": "corpus", "user": user}},
		"contexts": []any{map[string]any{"name": "corpus", "context": map[string]any{"cluster": "corpus", "user": "corpus"}}}}
	b, _ := json.MarshalIndent(kc, "", "  ")
	os.MkdirAll(filepath.Join(dir, "k8s"), 0o755)
	os.WriteFile(filepath.Join(dir, "k8s", "kubeconfig"), b, 0o600)

	fmt.Printf("Serving %d endpoints and a Kubernetes API for the corpus:\n\n%s\n", len(eps), notes.String())
	fmt.Printf("  targets:    %s\n  kubeconfig: %s\n\nLeave this running while you test; Ctrl-C stops it.\n",
		filepath.Join(dir, "endpoints", "targets.txt"), filepath.Join(dir, "k8s", "kubeconfig"))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig
	return nil
}

// middleboxNote names the endpoint the middlebox fronts: it is listed
// after the SSH endpoints, so "the endpoint above it" was wrong (TR-26).
func middleboxNote(direct string) string {
	return direct + " through a middlebox that drops large ClientHellos (branch-path.txt)"
}
