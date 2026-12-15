// Command rewrap finds quantum-vulnerable encryption and upgrades it.
package main

import (
	"bufio"
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"filippo.io/age"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/miteshpant/rewrap"

	"github.com/miteshpant/rewrap/pkg/agex"
	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/cbom"
	"github.com/miteshpant/rewrap/pkg/certlife"
	"github.com/miteshpant/rewrap/pkg/cloudscan"
	"github.com/miteshpant/rewrap/pkg/cmsx"
	"github.com/miteshpant/rewrap/pkg/demo"
	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/kem"
	"github.com/miteshpant/rewrap/pkg/keyring"
	"github.com/miteshpant/rewrap/pkg/kms"
	"github.com/miteshpant/rewrap/pkg/libscan"
	"github.com/miteshpant/rewrap/pkg/migrate"
	"github.com/miteshpant/rewrap/pkg/misuse"
	"github.com/miteshpant/rewrap/pkg/netscan"
	"github.com/miteshpant/rewrap/pkg/pgp"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/readiness"
	"github.com/miteshpant/rewrap/pkg/remediate"
	"github.com/miteshpant/rewrap/pkg/report"
	"github.com/miteshpant/rewrap/pkg/rwp"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/sig"
	"github.com/miteshpant/rewrap/pkg/store"
	"github.com/miteshpant/rewrap/pkg/winstore"
)

const usage = `Usage: rewrap <command> [flags] [args]

Find encryption that will break, and upgrade it.

Inventory
  scan <path|s3://bucket/prefix>   Find cryptographic material and score its exposure
  scan tls://host[:port] ssh://host   Check endpoints for post-quantum key exchange (or --targets file)
  report <scan.json> -o <file>     Convert a saved scan to html, json, sarif or csv
  import-cbom --vendor V <cbom.json> -o scan.json   Import a supplier's CycloneDX CBOM as a scan
  owners import <cmdb.csv|json> --plan plan.json   Import applications and owners (CSV, ServiceNow JSON)
  owners check --plan plan.json <scan.json>...      Share of findings with an owner, and the gaps
  tickets sync --plan plan.json --jira URL --project KEY | --servicenow URL [--apply] <scan.json>...
                                   One ticket per application at risk; updated on change, closed when fixed
  board --config plan.json <scan.json>...   Prioritized migration plan and board report
                                   (html, json or csv): systems, owners, target dates, exceptions
  inspect <file>                   Show the header of an RWP file (no key needed)
  misuse <dir> [--fix]             Find crypto misuse in Go, Python and Java code (static nonces, math/rand keys, disabled
                                   TLS verification, hardcoded keys, weak KDFs, ECB); --fix the safe ones
  libs <dir|image.tar|file>        Find cryptographic libraries (OpenSSL, Go, Java, Bouncy Castle) in
                                   binaries, root filesystems and docker save images; --matrix lists versions

Rollout
  pqcheck tls://host[:port]...     Test that the network path tolerates a post-quantum handshake
  remediate [platform]             Configuration to enable X25519MLKEM768 (nginx, apache, haproxy, …)
  aws --region R [--region R2]     Read-only inventory of KMS keys, ACM certificates, load balancers, API Gateway, CloudFront
  azure --subscription S | --vault URL   Read-only inventory of Key Vault keys and certificates, Application Gateway TLS
  gcp --project P                  Read-only inventory of Cloud KMS keys, load balancer SSL policies and certificates
  k8s [--context C]                Read-only inventory of a Kubernetes cluster: keys and certificates in Secrets, Ingress TLS, cert-manager, Istio mTLS
  traffic <logs>                   What real traffic negotiates, from Zeek ssl/ssh logs and firewall TLS logs (no connections made)
  windows [--store S] [--templates f.ldf] [--ad]Windows certificate stores and AD CS certificate templates (read-only)

Upgrade
  plan <location>                  Show what migrate would change (dry run)
  migrate <location>               Upgrade RWP files and import OpenPGP archives

Encryption
  encrypt [-p policy] [-o out] [file]   Encrypt a file or stdin by policy
  decrypt [-o out] [file]               Decrypt a file or stdin

OpenPGP
  pgp keygen --name N --email E -o key.asc --public pub.asc   Create a post-quantum OpenPGP key
  migrate <location> --policy openpgp-pq --pgp-key old.asc --pgp-key key.asc --pgp-recipient pub.asc
                                   Upgrade PGP archives in place, keeping the OpenPGP format

age
  age keygen -o id.txt             Create a post-quantum age identity (prints its age1pq1 recipient)
  migrate <location> --policy age-pq --age-identity old.txt --age-identity id.txt --age-recipient age1pq1…
                                   Upgrade age files in place, keeping the age format

Certificates
  cert renew --cert site.crt --key site.key [--acme-directory URL] [--http-listen :80 | --webroot DIR] [--acm-arn ARN]
                                   Reissue a certificate over ACME with a new key, keep a backup, optionally re-import into ACM
  cert acm-request --domain d [--key-type ecdsa-p256]   Request a new ACM certificate with a stronger key (DNS validation)
  cert k8s-renew --namespace N --name C [--algorithm ECDSA --size 384]   Reissue a cert-manager Certificate with a new key

CMS / S/MIME and ZIP
  cms keygen [--kem ML-KEM-1024] -o name   Create an ML-KEM key pair (name.key, name.pub) for CMS recipients
  migrate <location> --policy cms-pq --cms-key old.key --cms-key name.key --cms-recipient name.pub
                                   Re-encrypt CMS / S/MIME messages to ML-KEM recipients (opens in OpenSSL 3.6+)
  migrate <location> --policy zip-aes256 --zip-password-file pw.txt [--zip-new-password-file new.txt]
                                   Re-encrypt ZipCrypto and AES-128 ZIP archives with AES-256

Signatures
  sign [--anchor old.sig] <file>   Hybrid Ed25519 + ML-DSA-65 detached signature (<file>.rws);
                                   --anchor countersigns existing classical signatures
  verify [--require-pq] <file.rws> [file]   Verify a signature and its anchors (says if it is classical-only)

Keys and policies
  keygen [--scheme S] [--label L] [--rotate]   Create a key (X25519MLKEM768, X25519, Ed25519MLDSA65)
  keys                             List keys
  policies                         List policies

Control plane
  up [--scan <folder>]             Start the server, PostgreSQL and an agent with Docker, and run a first scan

Other
  index --list sites.txt --out dir   Build the Quantum Readiness Index dashboard for a list of sites
  demo [dir]                       Create sample data with legacy cryptography
  version                          Print the version

Common flags: --keyring <file>     (default $REWRAP_KEYRING or ~/.rewrap/keyring.json)
              --policies <file>    (JSON policy file merged over the built-ins)
              --kms-config <file>  (KMS providers: vault, aws, gcp, azure; or $REWRAP_KMS_CONFIG)
Run 'rewrap <command> -h' for the flags of one command.
`

// Exit codes.
const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
	exitGate  = 3 // scan --fail-on threshold reached
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	ctx            context.Context
}

type command func(e *env, args []string) error

var commands = map[string]command{
	"version":     cmdVersion,
	"keygen":      cmdKeygen,
	"keys":        cmdKeys,
	"policies":    cmdPolicies,
	"encrypt":     cmdEncrypt,
	"decrypt":     cmdDecrypt,
	"inspect":     cmdInspect,
	"scan":        cmdScan,
	"report":      cmdReport,
	"plan":        cmdPlan,
	"board":       cmdBoard,
	"libs":        cmdLibs,
	"import-cbom": cmdImportCBOM,
	"pqcheck":     cmdPQCheck,
	"remediate":   cmdRemediate,
	"aws":         cmdAWS,
	"azure":       cmdAzure,
	"gcp":         cmdGCP,
	"k8s":         cmdK8s,
	"traffic":     cmdTraffic,
	"windows":     cmdWindows,
	"misuse":      cmdMisuse,
	"migrate":     cmdMigrate,
	"demo":        cmdDemo,
	"sign":        cmdSign,
	"index":       cmdIndex,
	"pgp":         cmdPGP,
	"age":         cmdAge,
	"cms":         cmdCMS,
	"cert":        cmdCert,
	"verify":      cmdVerify,
	"up":          cmdUp,
	"owners":      cmdOwners,
	"tickets":     cmdTickets,
}

type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return exitUsage
		}
		return exitOK
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "rewrap: unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := cmd(&env{stdin: stdin, stdout: stdout, stderr: stderr, ctx: ctx}, args[1:])
	var ee exitError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.As(err, &ee):
		if ee.msg != "" {
			fmt.Fprintf(stderr, "rewrap: %s\n", ee.msg)
		}
		return ee.code
	}
	fmt.Fprintf(stderr, "rewrap: %v\n", err)
	return exitErr
}

// parse parses flags that may appear before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func newFlags(e *env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("rewrap "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	if flagSets != nil {
		flagSets.Store(name, fs) // for the compatibility test
	}
	return fs
}

// flagSets records every command's flags when set (tests only).
var flagSets *sync.Map

type common struct{ keyring, policies, kms *string }

func addCommon(fs *flag.FlagSet) common {
	return common{
		keyring:  fs.String("keyring", keyring.DefaultPath(), "keyring file"),
		policies: fs.String("policies", "", "JSON policy file merged over the built-in policies"),
		kms:      fs.String("kms-config", os.Getenv("REWRAP_KMS_CONFIG"), "JSON file configuring KMS providers (vault, aws, gcp, azure)"),
	}
}

func (c common) policySet() (*policy.Set, error) {
	if *c.policies == "" {
		return policy.Builtin(), nil
	}
	return policy.Load(*c.policies)
}

func (c common) client() (*rewrap.Client, error) {
	kr, err := keyring.Open(*c.keyring)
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

func cmdKeygen(e *env, args []string) error {
	fs := newFlags(e, "keygen")
	c := addCommon(fs)
	scheme := fs.String("scheme", kem.NameHybrid, "key scheme: X25519MLKEM768 (encryption), Ed25519MLDSA65 (signing) or X25519 (legacy)")
	label := fs.String("label", "", "human-readable label")
	rotate := fs.Bool("rotate", false, "retire current active keys of this scheme")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	kr, err := keyring.Open(*c.keyring)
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
	fs := newFlags(e, "keys")
	c := addCommon(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	kr, err := keyring.Open(*c.keyring)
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

func openIn(e *env, pos []string) (io.ReadCloser, error) {
	if len(pos) == 0 || pos[0] == "-" {
		return io.NopCloser(e.stdin), nil
	}
	return os.Open(pos[0])
}

// openOut returns the output writer and a commit function that makes the
// output visible only after success (files are written atomically).
func openOut(e *env, path string) (io.Writer, func(ok bool) error, error) {
	if path == "" || path == "-" {
		return e.stdout, func(bool) error { return nil }, nil
	}
	// Private (0600) until complete, and removed on every failure: for
	// decrypt it holds plaintext (QA MIG-11).
	tmp, err := os.CreateTemp(dirOf(path), ".rewrap-out-*")
	if err != nil {
		return nil, nil, err
	}
	return tmp, func(ok bool) error {
		cerr := tmp.Close()
		if !ok {
			return os.Remove(tmp.Name())
		}
		if cerr == nil {
			cerr = os.Rename(tmp.Name(), path)
		}
		if cerr != nil {
			os.Remove(tmp.Name())
		}
		return cerr
	}, nil
}

func dirOf(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[:i+1]
	}
	return "."
}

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

func cmdScan(e *env, args []string) error {
	fs := newFlags(e, "scan")
	c := addCommon(fs)
	format := fs.String("format", "", "output format: html, json, sarif, csv, cyclonedx (default: from -o extension, else a text summary)")
	out := fs.String("o", "", "write the report to this file")
	secrecy := secrecyFlag(fs, 10, "how long the data must stay confidential (10+ makes quantum-vulnerable findings critical)")
	shallow := fs.Bool("shallow", false, "read only the first 256 KiB of each object: faster, but misses archive members and keys further into text files")
	minRisk := fs.String("min-risk", "none", "only list findings at or above this risk")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	target := fs.String("target", "", "flag RWP files that do not meet this policy")
	maxObjects := fs.Int("max-objects", 0, "stop after this many objects")
	workers := fs.Int("workers", 8, "concurrent readers")
	noCode := fs.Bool("no-code", false, "do not scan source code for cryptographic API calls")
	targets := fs.String("targets", "", "file listing network endpoints (tls://host:port, ssh://host), one per line")
	host := fs.String("host", "", "record this machine name in the result, so host: owner patterns match its local paths (rewrap owners)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	var endpoints []string
	if *targets != "" {
		b, err := os.ReadFile(*targets)
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				endpoints = append(endpoints, l)
			}
		}
	}
	for _, p := range pos {
		if netscan.IsTarget(p) {
			endpoints = append(endpoints, p)
		}
	}
	if len(endpoints) == 0 && len(pos) != 1 {
		return exitError{exitUsage, "scan needs one location (a path, s3://bucket/prefix, tls://host:port or ssh://host) or --targets"}
	}
	mr, err := algo.ParseRisk(*minRisk)
	if err != nil {
		return err
	}
	ps, err := c.policySet()
	if err != nil {
		return err
	}
	scan.ToolVersion = rewrap.Version
	opts := scan.Options{SecrecyYears: *secrecy, Policies: ps, Target: *target, NoCode: *noCode, Shallow: *shallow}
	var res *scan.Result
	if len(endpoints) > 0 {
		res = netscan.Scan(e.ctx, endpoints, opts, *workers)
	} else {
		st, err := store.Open(e.ctx, pos[0])
		if err != nil {
			return err
		}
		res, err = scan.Run(e.ctx, st, scan.RunOptions{Options: opts, Workers: *workers, MaxObjects: *maxObjects, MinRisk: mr})
		if err != nil {
			return err
		}
		if store.IsDatabase(pos[0]) {
			// The connection's TLS, next to the columns.
			netscan.AddDatabaseTLS(e.ctx, res, pos[0], opts)
		}
	}
	if res != nil && *host != "" {
		res.Host = *host
	}
	if err := emit(e, res, *format, *out); err != nil {
		return err
	}
	if *failOn != "" {
		gate, err := algo.ParseRisk(*failOn)
		if err != nil {
			return err
		}
		for _, f := range res.Findings {
			if f.Risk >= gate {
				return exitError{exitGate, fmt.Sprintf("findings at or above %q risk (exit %d)", gate, exitGate)}
			}
		}
	}
	return nil
}

func emit(e *env, res *scan.Result, format, out string) error {
	if format == "" && out != "" {
		format = report.FormatForPath(out)
	}
	if format == "" {
		summary(e.stdout, res)
		return nil
	}
	w, commit, err := openOut(e, out)
	if err != nil {
		return err
	}
	err = report.Write(w, format, res)
	if cerr := commit(err == nil); err == nil {
		err = cerr
	}
	if err == nil && out != "" {
		fmt.Fprintf(e.stderr, "Scanned %s: %d with cryptography, %d quantum-vulnerable, score %d/100. Report: %s\n",
			plural(res.Summary.Objects, "object"), res.Summary.Findings, res.Summary.QuantumVulnerable, res.Score, out)
	}
	return err
}

func summary(w io.Writer, res *scan.Result) {
	s := res.Summary
	if len(res.Findings) > 0 && s.ByFormat[misuse.FormatMisuse]+s.ByFormat[misuse.FormatMisusePython]+s.ByFormat[misuse.FormatMisuseJava] == len(res.Findings) || (len(res.Findings) == 0 && strings.HasSuffix(res.Tool, "misuse")) {
		fmt.Fprintf(w, "Checked %s: %d source files (Go, Python, Java), %d findings (critical %d, high %d, medium %d)\n\n", res.Source, s.Objects, s.Findings,
			s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"])
		summaryTable(w, res)
		return
	}
	fmt.Fprintf(w, "Scanned %s: %s, %d with cryptography, %d quantum-vulnerable\n", res.Source, plural(s.Objects, "object"), s.Findings, s.QuantumVulnerable)
	switch res.Assessment {
	case scan.AssessmentNone:
		fmt.Fprintf(w, "Not assessed: nothing could be read (%d errors). This is not a clean result.\n\n", s.Errors)
	case scan.AssessmentPartial:
		fmt.Fprintf(w, "Exposure score: %d/100  (critical %d, high %d, medium %d, low %d)\nIncomplete evidence: %d of %d objects could not be read%s.\n\n",
			res.Score, s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"], s.ByRisk["low"], s.Errors, s.Objects, map[bool]string{true: ", and the scan was truncated"}[res.Truncated])
	default:
		fmt.Fprintf(w, "Exposure score: %d/100  (critical %d, high %d, medium %d, low %d)\n\n",
			res.Score, s.ByRisk["critical"], s.ByRisk["high"], s.ByRisk["medium"], s.ByRisk["low"])
	}
	if res.Assessment != scan.AssessmentNone {
		if why := scan.ScoreReason(s); why != "" {
			fmt.Fprintf(w, "%s\n\n", why)
		}
	}
	summaryTable(w, res)
}

func summaryTable(w io.Writer, res *scan.Result) {
	if len(res.Findings) == 0 {
		fmt.Fprintln(w, "No findings.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RISK\tFORMAT\tALGORITHMS\tLOCATION")
	for _, f := range res.Findings {
		var names []string
		for _, a := range f.Algorithms {
			names = append(names, a.Name)
		}
		loc := f.Location
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Risk, f.Format, strings.Join(names, ", "), loc)
	}
	tw.Flush()
	fmt.Fprintln(w, "\nAdd -o report.html for a shareable report (or -o report.sarif for code scanning).")
}

func cmdReport(e *env, args []string) error {
	fs := newFlags(e, "report")
	format := fs.String("format", "", "html, json, sarif or csv (default: from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "report needs a saved scan (rewrap scan <location> --format json -o scan.json)"}
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	var res scan.Result
	if err := json.Unmarshal(b, &res); err != nil {
		return fmt.Errorf("%s is not a rewrap JSON scan: %w", pos[0], err)
	}
	f := *format
	if f == "" {
		f = report.FormatForPath(*out)
	}
	return emit(e, &res, f, *out)
}

func cmdImportCBOM(e *env, args []string) error {
	fs := newFlags(e, "import-cbom")
	vendor := fs.String("vendor", "", "supplier name (used in locations and to match vendors in the planning file)")
	format := fs.String("format", "", "json (default with -o), html, sarif, csv or cyclonedx")
	out := fs.String("o", "", "output file (default: summary on stdout)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "import-cbom needs one CycloneDX file"}
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	scan.ToolVersion = rewrap.Version
	res, err := cbom.Read(f, cbom.ReadOptions{Vendor: *vendor})
	if err != nil {
		return fmt.Errorf("%s: %w", pos[0], err)
	}
	return emit(e, res, *format, *out)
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
		fmt.Fprintln(e.stdout, "\nRun 'rewrap remediate <platform>' for the configuration.")
		return nil
	}
	p, ok := remediate.Get(pos[0])
	if !ok {
		return exitError{exitUsage, "unknown platform " + pos[0] + " (run 'rewrap remediate' for the list)"}
	}
	if *jsonOut {
		return json.NewEncoder(e.stdout).Encode(p)
	}
	fmt.Fprintf(e.stdout, "%s\n\nRequires: %s\n\n%s\n", p.Name, p.Requires, p.Config)
	if p.Notes != "" {
		fmt.Fprintf(e.stdout, "\n%s\n", strings.Join(wrapText(p.Notes, 100), "\n"))
	}
	fmt.Fprintf(e.stdout, "\nVerify:\n%s\n", p.Verify)
	return nil
}

func cmdAWS(e *env, args []string) error {
	fs := newFlags(e, "aws")
	var regions multiFlag
	fs.Var(&regions, "region", "AWS region to inventory (repeatable)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || len(regions) == 0 {
		return exitError{exitUsage, "aws needs at least one --region (read-only; permissions: " + cloudscan.AWSPermissionsDoc + ")"}
	}
	clients, err := cloudscan.NewAWS(e.ctx, regions)
	if err != nil {
		return err
	}
	scan.ToolVersion = rewrap.Version
	return emitCloud(e, cloudscan.ScanAWS(e.ctx, clients, scan.Options{SecrecyYears: *secrecy}), *format, *out, *failOn)
}

// emitCloud writes a cloud inventory and applies the --fail-on gate.
func emitCloud(e *env, res *scan.Result, format, out, failOn string) error {
	if err := emit(e, res, format, out); err != nil {
		return err
	}
	if failOn != "" {
		gate, err := algo.ParseRisk(failOn)
		if err != nil {
			return err
		}
		for _, f := range res.Findings {
			if f.Risk >= gate {
				return exitError{exitGate, fmt.Sprintf("findings at or above %q risk (exit %d)", gate, exitGate)}
			}
		}
	}
	return nil
}

func cmdAzure(e *env, args []string) error {
	fs := newFlags(e, "azure")
	var subs, vaults multiFlag
	fs.Var(&subs, "subscription", "subscription ID: inventory its key vaults and application gateways (repeatable)")
	fs.Var(&vaults, "vault", "key vault URL, https://NAME.vault.azure.net (repeatable)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || len(subs)+len(vaults) == 0 {
		return exitError{exitUsage, "azure needs --subscription or --vault (read-only; tokens from AZURE_MANAGEMENT_TOKEN and AZURE_ACCESS_TOKEN, or managed identity; access: " + cloudscan.AzurePermissionsDoc + ")"}
	}
	scan.ToolVersion = rewrap.Version
	res := cloudscan.ScanAzure(e.ctx, cloudscan.AzureConfig{Subscriptions: subs, Vaults: vaults,
		ARMToken: kms.AzureManagementToken, VaultToken: kms.AzureDefaultToken}, scan.Options{SecrecyYears: *secrecy})
	return emitCloud(e, res, *format, *out, *failOn)
}

func cmdGCP(e *env, args []string) error {
	fs := newFlags(e, "gcp")
	var projects, locations multiFlag
	fs.Var(&projects, "project", "project ID (repeatable)")
	fs.Var(&locations, "location", "Cloud KMS location to list (repeatable; default: all)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || len(projects) == 0 {
		return exitError{exitUsage, "gcp needs at least one --project (read-only; token from GOOGLE_OAUTH_ACCESS_TOKEN or the metadata server; permissions: " + cloudscan.GCPPermissionsDoc + ")"}
	}
	scan.ToolVersion = rewrap.Version
	res := cloudscan.ScanGCP(e.ctx, cloudscan.GCPConfig{Projects: projects, Locations: locations, Token: kms.GCPDefaultToken}, scan.Options{SecrecyYears: *secrecy})
	return emitCloud(e, res, *format, *out, *failOn)
}

func cmdK8s(e *env, args []string) error {
	fs := newFlags(e, "k8s")
	var namespaces multiFlag
	kctx := fs.String("context", "", "kubeconfig context (default: the current context)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file (default: kubectl's; a JSON kubeconfig needs no kubectl)")
	inCluster := fs.Bool("in-cluster", false, "use the pod's service account (when running inside the cluster)")
	fs.Var(&namespaces, "namespace", "namespace to scan (repeatable; default: all)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return exitError{exitUsage, "k8s takes no arguments (read-only; access: " + k8sscan.PermissionsDoc + ")"}
	}
	cfg, err := loadK8s(e.ctx, *inCluster, *kubeconfig, *kctx)
	if err != nil {
		return err
	}
	scan.ToolVersion = rewrap.Version
	res := k8sscan.Scan(e.ctx, cfg, k8sscan.Options{Options: scan.Options{SecrecyYears: *secrecy}, Namespaces: namespaces})
	return emitCloud(e, res, *format, *out, *failOn)
}

// cmdTraffic reads network sensor and firewall logs: passive discovery of
// the TLS and SSH endpoints in use and what they negotiate.
func cmdTraffic(e *env, args []string) error {
	fs := newFlags(e, "traffic")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "traffic needs log files or folders: Zeek ssl.log, ssh.log and x509.log (TSV or JSON, .gz too), or a firewall TLS/decryption log exported as CSV with a header row"}
	}
	scan.ToolVersion = rewrap.Version
	res, err := netscan.ImportLogs(pos, scan.Options{SecrecyYears: *secrecy})
	if err != nil {
		return err
	}
	return emitCloud(e, res, *format, *out, *failOn)
}

// cmdWindows inventories Windows certificate stores (on Windows) and AD CS
// certificate templates (from an ldifde export anywhere, or from Active
// Directory on a domain-joined machine).
func cmdWindows(e *env, args []string) error {
	fs := newFlags(e, "windows")
	var stores, templates multiFlag
	fs.Var(&stores, "store", `certificate store to read, LocalMachine\My or CurrentUser\My (repeatable; default: the personal, web hosting and Remote Desktop stores)`)
	fs.Var(&templates, "templates", "AD CS templates exported with ldifde (repeatable; any system)")
	ad := fs.Bool("ad", false, "also read the forest's AD CS templates from Active Directory (domain-joined Windows)")
	noStores := fs.Bool("no-stores", false, "do not read certificate stores (templates only)")
	secrecy := secrecyFlag(fs, 10, "how long the protected data must stay confidential")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return exitError{exitUsage, "windows takes no arguments; name stores with --store and template exports with --templates"}
	}
	readStores := !*noStores && (winstore.Supported() || len(stores) > 0)
	if !readStores && len(templates) == 0 && !*ad {
		return exitError{exitUsage, "nothing to read: certificate stores can only be read on Windows; pass --templates templates.ldf (export with: ldifde -f templates.ldf -d \"CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=...\" -p onelevel)"}
	}
	var entries []winstore.Entry
	var ts []winstore.Template
	var errs []string
	if readStores {
		list := []string(stores)
		if len(list) == 0 {
			list = winstore.DefaultStores
		}
		for _, s := range list {
			es, err := winstore.ReadStore(s)
			if err != nil {
				if errors.Is(err, winstore.ErrNotWindows) {
					return err
				}
				errs = append(errs, err.Error())
			}
			entries = append(entries, es...)
		}
	}
	for _, p := range templates {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		got, err := winstore.ParseLDIF(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if len(got) == 0 {
			errs = append(errs, p+": no certificate templates in this export")
		}
		ts = append(ts, got...)
	}
	if *ad {
		got, err := winstore.ReadAD(e.ctx)
		if err != nil {
			return err
		}
		ts = append(ts, got...)
	}
	host, _ := os.Hostname()
	scan.ToolVersion = rewrap.Version
	res := winstore.Combined(host, "Windows certificate stores and AD CS templates", entries, ts, errs, scan.Options{SecrecyYears: *secrecy})
	return emitCloud(e, res, *format, *out, *failOn)
}

// loadK8s finds a cluster's settings: the pod's service account, a JSON
// kubeconfig read directly, or kubectl's view of a YAML one.
func loadK8s(ctx context.Context, inCluster bool, kubeconfig, kctx string) (*k8sscan.Config, error) {
	if inCluster {
		return k8sscan.LoadInCluster()
	}
	if kubeconfig != "" {
		if b, err := os.ReadFile(kubeconfig); err == nil && strings.HasPrefix(strings.TrimSpace(string(b)), "{") {
			return k8sscan.ParseKubeconfig(b, kctx)
		}
	}
	return k8sscan.LoadKubectl(ctx, kubeconfig, kctx)
}

func cmdMisuse(e *env, args []string) error {
	fs := newFlags(e, "misuse")
	format := fs.String("format", "", "html, json, sarif or csv (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	fix := fs.Bool("fix", false, "rewrite the findings that have a safe mechanical fix (math/rand.Read, old TLS versions)")
	tests := fs.Bool("include-tests", false, "also check _test.go files and test helper packages")
	rules := fs.Bool("rules", false, "list the rules and exit")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *rules {
		tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "RULE\tRISK\tTITLE\tAUTOFIX")
		for _, r := range misuse.Rules() {
			_, auto := misuse.Fixable[r.ID]
			fmt.Fprintf(tw, "%s\t%s\t%s\t%v\n", r.ID, r.Risk, r.Title, auto)
		}
		return tw.Flush()
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "misuse needs one directory of Go code"}
	}
	scan.ToolVersion = rewrap.Version
	if *fix {
		n := 0
		err := filepath.WalkDir(pos[0], func(p string, d iofs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
				return err
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out, fixed, err := misuse.Fix(p, src)
			if err != nil || len(fixed) == 0 {
				return nil // unparsable files are reported by the check below
			}
			n += len(fixed)
			for _, f := range fixed {
				fmt.Fprintf(e.stderr, "fixed %s:%d %s\n", f.File, f.Line, f.Rule)
			}
			info, _ := d.Info()
			return os.WriteFile(p, out, info.Mode().Perm())
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(e.stderr, "fixed %d finding(s); review the changes and run your tests\n", n)
	}
	res, err := misuse.CheckDir(e.ctx, pos[0], misuse.Options{IncludeTests: *tests})
	if err != nil {
		return err
	}
	if err := emit(e, res, *format, *out); err != nil {
		return err
	}
	if *failOn != "" {
		gate, err := algo.ParseRisk(*failOn)
		if err != nil {
			return err
		}
		for _, f := range res.Findings {
			if f.Risk >= gate {
				return exitError{exitGate, fmt.Sprintf("findings at or above %q risk (exit %d)", gate, exitGate)}
			}
		}
	}
	return nil
}

func cmdLibs(e *env, args []string) error {
	fs := newFlags(e, "libs")
	format := fs.String("format", "", "html, json, sarif, csv or cyclonedx (default: summary, or from -o extension)")
	out := fs.String("o", "", "output file (default stdout)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any finding is at or above this risk (for CI)")
	matrix := fs.Bool("matrix", false, "print the capability matrix and exit")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *matrix {
		tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "LIBRARY\tSINCE\tCAPABILITY\tSOURCE")
		for _, m := range libscan.Matrix() {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Library, m.Since, m.Capability, m.Source)
		}
		tw.Flush()
		fmt.Fprintf(e.stdout, "\nLast verified %s. Details: docs/capabilities.md\n", libscan.MatrixVerified)
		return nil
	}
	if len(pos) != 1 {
		return exitError{exitUsage, "libs needs one directory, image tarball (docker save) or file"}
	}
	scan.ToolVersion = rewrap.Version
	res, err := libscan.Scan(e.ctx, pos[0], libscan.Options{})
	if err != nil {
		return err
	}
	if err := emit(e, res, *format, *out); err != nil {
		return err
	}
	if *failOn != "" {
		gate, err := algo.ParseRisk(*failOn)
		if err != nil {
			return err
		}
		for _, f := range res.Findings {
			if f.Risk >= gate {
				return exitError{exitGate, fmt.Sprintf("findings at or above %q risk (exit %d)", gate, exitGate)}
			}
		}
	}
	return nil
}

func cmdBoard(e *env, args []string) error {
	fs := newFlags(e, "board")
	cfgPath := fs.String("config", "", "planning file: systems, owners, target dates and exceptions (JSON)")
	format := fs.String("format", "", "html, json, csv, or federal (the OMB M-23-02 inventory of quantum-vulnerable cryptography, CSV) (default: from -o extension, else html)")
	out := fs.String("o", "", "output file (default stdout)")
	org := fs.String("org", "", "organization name shown in the report")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return exitError{exitUsage, "board needs one or more saved scans (rewrap scan <location> --format json -o scan.json)"}
	}
	cfg := &plan.Config{}
	if *cfgPath != "" {
		b, err := os.ReadFile(*cfgPath)
		if err != nil {
			return err
		}
		if cfg, err = plan.ParseConfig(b); err != nil {
			return fmt.Errorf("%s: %w", *cfgPath, err)
		}
	}
	var results []*scan.Result
	for _, path := range pos {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var res scan.Result
		if err := json.Unmarshal(b, &res); err != nil {
			return fmt.Errorf("%s is not a rewrap JSON scan: %w", path, err)
		}
		results = append(results, &res)
	}
	p := plan.Build(results, cfg.Systems, cfg.Exceptions, time.Now(), cfg.Vendors...)
	p.Organization = cfg.Organization
	if *org != "" {
		p.Organization = *org
	}
	f := *format
	if f == "" {
		switch strings.ToLower(filepath.Ext(*out)) {
		case ".json":
			f = "json"
		case ".csv":
			f = "csv"
		default:
			f = "html"
		}
	}
	var w io.Writer = e.stdout
	if *out != "" {
		file, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer file.Close()
		w = file
	}
	switch f {
	case "html":
		err = plan.Board(w, p, plan.BoardOptions{})
	case "csv":
		err = plan.CSV(w, p)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		err = enc.Encode(p)
	case "federal":
		// The OMB M-23-02 / M-26-15 inventory of quantum-vulnerable
		// cryptography, as CSV; what is missing goes to standard error.
		rows, sum := plan.FederalInventory(results, cfg.Systems, cfg.Exceptions, cfg.Vendors)
		if err = plan.WriteFederalCSV(w, rows); err == nil {
			fmt.Fprint(e.stderr, sum.String())
		}
		return err
	case "federal-plan":
		// The OMB M-26-15 migration plan: one row per system with fix or
		// replace, deadlines, the target date's phase and TLS 1.3.
		rows, sum := plan.FederalMigrationPlan(results, cfg.Systems, cfg.Vendors, time.Now())
		if err = plan.WriteMigrationCSV(w, rows); err == nil {
			fmt.Fprint(e.stderr, sum.String())
		}
		return err
	default:
		return exitError{exitUsage, "unknown format " + f + " (html, json, csv, federal or federal-plan)"}
	}
	if err == nil && *out != "" {
		fmt.Fprintf(e.stderr, "%d at risk, %d ready, %d accepted, %d overdue systems → %s\n",
			p.Totals.AtRisk, p.Totals.Ready, p.Totals.Excepted, p.Totals.Overdue, *out)
	}
	return err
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
	if !dryRun && !*yes {
		fmt.Fprintf(e.stderr, "Upgrade cryptography in %s to policy %q? Each file is verified before it is replaced. [y/N] ", st.URL(""), policyName(cl, *pol))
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

func cmdDemo(e *env, args []string) error {
	fs := newFlags(e, "demo")
	upload := fs.String("upload", "", "also upload the demo data to this S3 location (creates the bucket)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	dir := "rewrap-demo"
	if len(pos) > 0 {
		dir = pos[0]
	}
	l, err := demo.Generate(dir)
	if err != nil {
		return err
	}
	if *upload != "" {
		if err := uploadDemo(e, l, *upload); err != nil {
			return err
		}
		l.Data = *upload
	}
	fmt.Fprintf(e.stdout, `Created %d demo files in %s

Try:
  rewrap scan %s                                   # what is at risk?
  rewrap scan %s -o report.html                    # shareable report
  rewrap plan %s --keyring %s --pgp-key %s
  rewrap migrate %s --keyring %s --pgp-key %s --yes
  rewrap scan %s                                   # score after the upgrade
`, len(l.Files), l.Data, l.Data, l.Data, l.Data, l.Keyring, l.PGPKey, l.Data, l.Keyring, l.PGPKey, l.Data)
	return nil
}

func uploadDemo(e *env, l *demo.Layout, location string) error {
	dst, err := store.OpenS3(e.ctx, location)
	if err != nil {
		return err
	}
	if err := dst.CreateBucket(e.ctx); err != nil && !strings.Contains(err.Error(), "BucketAlready") {
		return fmt.Errorf("create bucket: %w", err)
	}
	for _, rel := range l.Files {
		f, err := os.Open(filepath.Join(l.Data, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		st, _ := f.Stat()
		err = dst.Put(e.ctx, rel, f, st.Size())
		f.Close()
		if err != nil {
			return fmt.Errorf("upload %s: %w", rel, err)
		}
	}
	fmt.Fprintf(e.stdout, "Uploaded %d demo files to %s\n", len(l.Files), location)
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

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
	kr, err := keyring.Open(*c.keyring)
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
	var as []sig.Anchor
	for _, a := range anchors {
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
	dst := *out
	if dst == "" {
		dst = pos[0] + ".rws"
	}
	if err := os.WriteFile(dst, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Signed %s with %s (%s), %d anchor(s): %s\n", pos[0], k.KID, k.Scheme, len(as), dst)
	return nil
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

func cmdIndex(e *env, args []string) error {
	fs := newFlags(e, "index")
	var lists multiFlag
	fs.Var(&lists, "list", "site list: lines of domain, rank,domain or domain,category (repeatable; append :category to set a default)")
	optout := fs.String("optout", "", "file of domains to exclude")
	out := fs.String("out", "", "output directory for the dashboard and data")
	previous := fs.String("previous", "", "previous latest.json, to report changes")
	history := fs.String("history", "", "history.json to extend")
	workers := fs.Int("workers", 16, "concurrent probes")
	timeout := fs.Duration("timeout", 8*time.Second, "per-connection timeout")
	maxSites := fs.Int("max", 0, "probe at most this many sites (0 = all)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if len(lists) == 0 || *out == "" {
		return exitError{exitUsage, "index needs --list and --out"}
	}
	var targets []readiness.Target
	seen := map[string]bool{}
	for _, l := range lists {
		path, cat := l, "top"
		if i := strings.LastIndex(l, ":"); i > 0 && !strings.Contains(l[i:], string(filepath.Separator)) {
			path, cat = l[:i], l[i+1:]
		}
		ts, err := readiness.LoadTargets(path, cat)
		if err != nil {
			return err
		}
		for _, t := range ts {
			if !seen[t.Domain] {
				seen[t.Domain] = true
				targets = append(targets, t)
			}
		}
	}
	if *optout != "" {
		b, err := os.ReadFile(*optout)
		if err != nil {
			return err
		}
		var domains []string
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				domains = append(domains, l)
			}
		}
		targets = readiness.ApplyOptOut(targets, domains)
	}
	if *maxSites > 0 && len(targets) > *maxSites {
		targets = targets[:*maxSites]
	}
	fmt.Fprintf(e.stderr, "Probing %d sites...\n", len(targets))
	snap := readiness.Run(e.ctx, targets, readiness.Options{Workers: *workers, Timeout: *timeout})
	snap.Tool = "rewrap " + rewrap.Version
	var prev *readiness.Snapshot
	if *previous != "" {
		p, err := readiness.Load(*previous)
		if err != nil {
			return err
		}
		prev = p
	}
	var hist []readiness.HistoryPoint
	if *history != "" {
		h, err := readiness.LoadHistory(*history)
		if err != nil {
			return err
		}
		hist = h
	}
	hist = readiness.AppendHistory(hist, snap)
	delta := readiness.Compare(prev, snap)
	if err := readiness.WriteSite(*out, snap, delta, hist); err != nil {
		return err
	}
	s := snap.Summary
	fmt.Fprintf(e.stdout, "%d of %d reachable sites (%.1f%%) negotiate post-quantum key exchange; %d unreachable; %d accept TLS 1.0/1.1. Dashboard: %s\n",
		s.PostQuantum, s.Reachable, s.PercentPQ, s.Scanned-s.Reachable, s.LegacyTLS, filepath.Join(*out, "index.html"))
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
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *email == "" || *out == "" || *pubOut == "" {
		return exitError{exitUsage, "pgp keygen needs --email, -o and --public"}
	}
	k, err := pgp.GenerateKey(*name, *email)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, k.PrivateArmored, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(*pubOut, k.PublicArmored, 0o644); err != nil {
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

// readSecretFile reads a password from a file (first line, without its
// line ending) or, when no file is named, from an environment variable.
// Passwords are never taken as command-line arguments: those are visible
// to other users in the process list.
func readSecretFile(path, envVar string) ([]byte, error) {
	if path == "" {
		if envVar != "" {
			return []byte(os.Getenv(envVar)), nil
		}
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "" {
		return nil, fmt.Errorf("%s: empty password", path)
	}
	return []byte(line), nil
}

func cmdCMS(e *env, args []string) error {
	if len(args) == 0 || args[0] != "keygen" {
		return exitError{exitUsage, "usage: rewrap cms keygen [--kem ML-KEM-768|ML-KEM-1024] -o name"}
	}
	fs := newFlags(e, "cms keygen")
	out := fs.String("o", "", "writes name.key (private, mode 0600) and name.pub")
	kemName := fs.String("kem", "ML-KEM-768", "ML-KEM-768 or ML-KEM-1024")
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
	if err := os.WriteFile(*out+".key", priv, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(*out+".pub", pub, 0o644); err != nil {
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
	if err := os.WriteFile(*out, []byte(content), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Created %s age identity in %s\nRecipient: %s\n", kind, *out, recipient)
	return nil
}

// secrecyFlag defines --secrecy-years, refusing a negative number of years
// (QA SCAN-21).
func secrecyFlag(fs *flag.FlagSet, def int, usage string) *int {
	v := def
	fs.Func("secrecy-years", usage+fmt.Sprintf(" (default %d)", def), func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil {
			return err
		}
		if n < 0 {
			return fmt.Errorf("must be 0 or more years, not %d", n)
		}
		v = n
		return nil
	})
	return &v
}

// plural writes "1 object", "2 objects".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
