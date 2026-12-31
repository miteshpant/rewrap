// Package scan finds cryptographic material in files and objects and
// classifies how exposed it is: today, and to a future quantum computer.
//
// Detection is content-based (magic bytes and light parsing of the first
// part of each object), so it works for misnamed files. It never needs keys
// and never decrypts anything.
package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/policy"
	"github.com/miteshpant/rewrap/pkg/rwp"
)

// Formats reported in findings.
const (
	FormatRWP          = "RWP"
	FormatOpenPGP      = "OpenPGP message"
	FormatOpenPGPKey   = "OpenPGP key"
	FormatAge          = "age"
	FormatJWE          = "JWE"
	FormatCertificate  = "X.509 certificate"
	FormatPrivateKey   = "Private key"
	FormatPublicKey    = "Public key"
	FormatSSHKey       = "OpenSSH private key"
	FormatCMS          = "CMS/S-MIME enveloped data"
	FormatOpenSSL      = "OpenSSL enc"
	FormatZip          = "Encrypted ZIP"
	FormatJKS          = "Java keystore"
	FormatPKCS12       = "PKCS#12 keystore"
	FormatPGPSignature = "OpenPGP signature"
	FormatCMSSignature = "CMS/S-MIME signature"
	FormatRWS          = "Rewrap signature"
	FormatCSR          = "Certificate request"
	FormatCRL          = "Certificate revocation list"
	FormatSSHPublic    = "SSH public key"
	FormatSSHCert      = "SSH certificate"
	FormatAgeIdentity  = "age identity"
	FormatPuTTY        = "PuTTY private key"
	Format7z           = "Encrypted 7z"
	FormatDHParams     = "Diffie-Hellman parameters"
)

const adviceReanchor = "Classical signature: countersign it with a hybrid post-quantum signature (`rewrap sign --anchor <this file> <document>`) so evidence survives once RSA/ECDSA can be forged."

// How a finding can be migrated.
const (
	MigrateRewrap  = "rewrap"            // RWP: rewrap migrate re-encrypts with its own keys
	MigrateWithKey = "decrypt-reencrypt" // needs the current private key or passphrase
	MigrateManual  = "manual"            // rotate keys / reissue certificates
)

// HeadSize is how many leading bytes of each object detectors look at.
const HeadSize = 256 * 1024

// Finding describes one object containing cryptographic material.
type Finding struct {
	Location          string            `json:"location"`
	Line              int               `json:"line,omitempty"` // for source code findings
	Size              int64             `json:"size"`
	Format            string            `json:"format"`
	Algorithms        []algo.Info       `json:"algorithms"`
	Risk              algo.Risk         `json:"risk"`
	QuantumVulnerable bool              `json:"quantum_vulnerable"`
	Detail            string            `json:"detail,omitempty"`
	Advice            string            `json:"advice,omitempty"`
	Migrate           string            `json:"migrate,omitempty"`
	Policy            string            `json:"policy,omitempty"`
	KIDs              []string          `json:"kids,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	// Lines lists every line a source or configuration finding covers
	// (Line is the first), so each can be annotated (SARIF).
	Lines []int `json:"lines,omitempty"`

	minRisk algo.Risk
	// maxRisk caps a finding that is a build setting, not data or traffic
	// under a weak key: the long-secrecy rule does not raise it.
	maxRisk algo.Risk
	details []string
	base64  bool // found in base64-decoded content
}

// Options tune classification.
type Options struct {
	// SecrecyYears is how long the scanned data must stay confidential.
	// Quantum-vulnerable protection for 10+ years is critical.
	SecrecyYears int
	// Policies and Target, when set, flag RWP files that do not meet the
	// target policy.
	Policies *policy.Set
	Target   string
	// NoCode disables source code detection.
	NoCode bool
	// Shallow looks only at the first HeadSize bytes of each object: no
	// archive members, no keys further into text files.
	Shallow bool
}

func (f *Finding) add(names ...string) {
	for _, n := range names {
		f.Algorithms = append(f.Algorithms, algo.Classify(n))
	}
}

func (f *Finding) addInfo(i algo.Info) { f.Algorithms = append(f.Algorithms, i) }

func (f *Finding) note(format string, args ...any) {
	f.details = append(f.details, fmt.Sprintf(format, args...))
}

func (f *Finding) label(k, v string) {
	if f.Labels == nil {
		f.Labels = map[string]string{}
	}
	f.Labels[k] = v
}

// SetMinRisk sets the least risk Finalize assigns, for findings whose risk
// does not come from an algorithm (traffic in clear, a policy that allows
// it).
func (f *Finding) SetMinRisk(r algo.Risk) { f.minRisk = max(f.minRisk, r) }

// Finalize computes risk, advice and migration path from the algorithms.
// Detectors outside this package (network probes, code scanning) call it
// after filling in Algorithms and Detail.
func (f *Finding) Finalize(o Options) *Finding { return f.finalize(o) }

func (f *Finding) finalize(o Options) *Finding {
	// A bundle of certificates under the same kind of key names it once.
	uniq := f.Algorithms[:0]
	for i, a := range f.Algorithms {
		if !slices.Contains(f.Algorithms[:i], a) {
			uniq = append(uniq, a)
		}
	}
	clear(f.Algorithms[len(uniq):])
	f.Algorithms = uniq
	best := algo.Info{}
	f.Risk = f.minRisk
	for _, a := range f.Algorithms {
		if a.QuantumVulnerable {
			f.QuantumVulnerable = true
		}
		if r := a.RiskFor(o.SecrecyYears); r > f.Risk || (r == f.Risk && best.Advice == "") {
			if r > f.Risk {
				f.Risk = r
			}
			if a.Advice != "" {
				best = a
			}
		}
	}
	if f.maxRisk > 0 && f.Risk > f.maxRisk {
		f.Risk = f.maxRisk
	}
	if f.Advice == "" {
		f.Advice = best.Advice
		if a := certificateAdvice(f, best); a != "" {
			f.Advice = a
		}
	}
	if f.Detail == "" {
		f.Detail = strings.Join(f.details, "; ")
	}
	if f.Migrate == "" {
		f.Migrate = MigrateManual
	}
	return f
}

type detector func(name string, data []byte, o Options) *Finding

var detectors = []detector{
	detectRWP, detectRWS, detectAge, detectPGP, detectPEM, detectCMS,
	detectOpenSSL, detectZip, detectJKS, detectDERCert, detectDERKey, detectPKCS12, detectJWE, detectJWK,
	detectAgeIdentity, detectPuTTY, detectSSHPublic, detect7z, detectUTF16,
	detectServerConfig, detectManifest,
	detectCode,
}

var testPath = regexp.MustCompile(`(?i)(^|[/._-])(tests?|specs?|fixtures?|mocks?|testdata|testfixtures|testing|benchmarks?|e2e|__tests__)([/._-]|$)|_test\.go$`)

// Java and Kotlin name test classes TestFoo and FooTest; only their files
// (a Ruby TestHarness.rb is not a test by this rule: review PF-4).
var testClass = regexp.MustCompile(`(^|/)Test[A-Z][^/]*\.(java|kt)$|[a-z]Tests?\.(java|kt)$`)

// IsTestPath reports whether a path looks like test code or test data, by
// the naming conventions of Go, Java, Python and JavaScript projects. It is
// a label for triage, not a reason to hide a finding.
func IsTestPath(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	return testPath.MatchString(p) || testClass.MatchString(p)
}

// Detect inspects the leading bytes of an object. It returns nil when the
// data contains no recognized cryptographic material.
func Detect(name string, data []byte, o Options) *Finding {
	if len(data) > HeadSize {
		data = data[:HeadSize]
	}
	for _, d := range detectors {
		if f := safe(d, name, data, o); f != nil {
			applyFormatPolicy(f, o)
			if IsTestPath(name) {
				f.label("test_code", "yes") // still reported: test keys leak and get copied
			}
			return f.finalize(o)
		}
	}
	// Databases and config files often hold encrypted blobs as base64 text.
	if dec := decodeBase64(data); dec != nil {
		for _, d := range detectors[:len(detectors)-1] { // not the code detector
			if f := safe(d, name, dec, o); f != nil {
				f.note("base64-encoded")
				f.Detail = ""
				f.base64 = true
				return f.finalize(o)
			}
		}
	}
	return nil
}

// MaxSourceSize is the size up to which source code, server configuration
// and dependency files are analysed in full; larger ones in their first
// 256 KiB (and listed as read in part).
var MaxSourceSize int64 = 16 << 20

// wholeDetectors read a file's text in full, not its head: what they look
// for can be anywhere in it.
var wholeDetectors = []detector{detectServerConfig, detectManifest, detectCode}

// DetectWhole runs the detectors that read a whole text file (source code,
// server configuration, dependency manifests) on all of data, for a file
// larger than HeadSize.
func DetectWhole(name string, data []byte, o Options) *Finding {
	for _, d := range wholeDetectors {
		if f := safe(d, name, data, o); f != nil {
			applyFormatPolicy(f, o)
			if IsTestPath(name) {
				f.label("test_code", "yes")
			}
			return f.finalize(o)
		}
	}
	return nil
}

// wholeFormat reports the formats DetectWhole finds.
func wholeFormat(f *Finding) bool {
	return f == nil || f.Format == FormatCode || f.Format == FormatTLSConfig || f.Format == FormatSSHConfig || f.Format == FormatManifest
}

func decodeBase64(data []byte) []byte {
	s := strings.TrimSpace(string(data))
	if len(s) < 24 || strings.ContainsAny(s, " \t-.{}") {
		return nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")); err == nil {
			return b
		}
	}
	return nil
}

func safe(d detector, name string, data []byte, o Options) (f *Finding) {
	defer func() {
		if recover() != nil {
			f = nil
		}
	}()
	return d(name, data, o)
}

// ---------------------------------------------------------------- RWP

func detectRWP(_ string, data []byte, o Options) *Finding {
	if !rwp.IsRWP(data) {
		return nil
	}
	h, err := rwp.ReadHeader(bytes.NewReader(data))
	if err != nil {
		// A file that starts as Rewrap's but whose header Rewrap refuses is
		// reported, never skipped: a header crafted to read differently in
		// other readers must not make a file vanish from the inventory
		// (QA CRYPTO-1).
		f := &Finding{Format: FormatRWP, minRisk: algo.RiskMedium}
		f.note("header refused: %v", err)
		f.Advice = "Rewrap cannot read this file's header, and other readers may read it differently. Find out who wrote it; re-encrypt its content from a trusted copy."
		return f
	}
	f := &Finding{Format: FormatRWP, Policy: h.Policy, Migrate: MigrateRewrap}
	for _, r := range h.Recipients {
		f.add(policy.RecipientAlgorithm(r))
		if r.KID != "" {
			f.KIDs = append(f.KIDs, r.KID)
		}
	}
	f.add(h.AEAD)
	f.note("policy %q", h.Policy)
	if o.Policies != nil && o.Target != "" {
		if ok, reason := o.Policies.Compliant(h, o.Target); !ok {
			f.note("not compliant with %q: %s", o.Target, reason)
			if f.minRisk < algo.RiskLow {
				f.minRisk = algo.RiskLow
			}
			f.Advice = fmt.Sprintf("Run `rewrap migrate --policy %s` (re-encrypts with a fresh data key).", o.Target)
		}
	}
	return f
}

// ---------------------------------------------------------------- RWS

func detectRWS(_ string, data []byte, _ Options) *Finding {
	t := bytes.TrimSpace(data)
	if !bytes.HasPrefix(t, []byte("{")) || !bytes.Contains(t[:min(len(t), 64)], []byte(`"rws"`)) {
		return nil
	}
	var env struct {
		RWS    int    `json:"rws"`
		Alg    string `json:"alg"`
		KID    string `json:"kid"`
		Signed string `json:"signed"`
	}
	if json.Unmarshal(t, &env) != nil || env.RWS != 1 || env.Alg == "" {
		return nil
	}
	f := &Finding{Format: FormatRWS, Migrate: MigrateManual}
	a := algo.Classify(env.Alg)
	if a.Kind == algo.Asymmetric || a.Kind == algo.Unknown {
		a.Kind = algo.Signature
	}
	f.Algorithms = append(f.Algorithms, a)
	if env.KID != "" {
		f.KIDs = []string{env.KID}
	}
	f.note("signed %s", env.Signed)
	return f
}

// ---------------------------------------------------------------- age

const ageMagic = "age-encryption.org/v1\n"

func detectAge(_ string, data []byte, _ Options) *Finding {
	if bytes.HasPrefix(data, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
		if b, _ := pem.Decode(data); b != nil {
			data = b.Bytes
		} else {
			body := strings.TrimPrefix(string(data), "-----BEGIN AGE ENCRYPTED FILE-----")
			body, _, _ = strings.Cut(body, "-----END")
			dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
			if err != nil {
				return nil
			}
			data = dec
		}
	}
	if !bytes.HasPrefix(data, []byte(ageMagic)) {
		return nil
	}
	f := &Finding{Format: FormatAge, Migrate: MigrateWithKey}
	for _, line := range strings.Split(string(data[len(ageMagic):]), "\n") {
		if strings.HasPrefix(line, "---") {
			break
		}
		if !strings.HasPrefix(line, "-> ") {
			continue
		}
		typ := strings.Fields(line[3:])
		if len(typ) == 0 {
			continue
		}
		switch t := typ[0]; t {
		case "X25519":
			f.add("X25519")
		case "ssh-ed25519":
			f.add("X25519")
			f.note("ssh-ed25519 recipient (converted to X25519)")
		case "ssh-rsa":
			f.add("RSA-OAEP")
		case "scrypt":
			f.note("passphrase (scrypt) recipient")
		case "mlkem768x25519":
			f.add("ML-KEM-768+X25519")
		case "piv-p256", "p256tag":
			f.add("ECDH-P256")
		default:
			f.addInfo(algo.Info{Name: "age plugin " + t, Kind: algo.Unknown, Risk: algo.RiskMedium, Advice: "Unknown age plugin recipient: review manually."})
		}
	}
	f.add("ChaCha20-Poly1305")
	return f
}

// ---------------------------------------------------------------- OpenPGP

var pgpCiphers = map[packet.CipherFunction]string{
	packet.Cipher3DES: "3DES", packet.CipherCAST5: "CAST5",
	packet.CipherAES128: "AES-128", packet.CipherAES192: "AES-192", packet.CipherAES256: "AES-256",
	1: "IDEA", 4: "Blowfish", 10: "Twofish-256", 11: "Camellia-128", 12: "Camellia-192", 13: "Camellia-256",
}

func pgpCipher(c packet.CipherFunction) string {
	if n, ok := pgpCiphers[c]; ok {
		return n
	}
	return fmt.Sprintf("OpenPGP cipher %d", c)
}

func pgpPubAlgo(a packet.PublicKeyAlgorithm, bits uint16) string {
	switch a {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		if bits > 0 {
			return fmt.Sprintf("RSA-%d", bits)
		}
		return "RSA"
	case packet.PubKeyAlgoElGamal:
		return "ElGamal"
	case packet.PubKeyAlgoDSA:
		return "DSA"
	case packet.PubKeyAlgoECDH:
		return "ECDH"
	case packet.PubKeyAlgoECDSA:
		return "ECDSA"
	case packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoEd25519:
		return "Ed25519"
	case packet.PubKeyAlgoEd448:
		return "Ed448"
	case packet.PubKeyAlgoX25519:
		return "X25519"
	case packet.PubKeyAlgoX448:
		return "X448"
	case packet.PubKeyAlgoMlkem768X25519:
		return "ML-KEM-768+X25519"
	case packet.PubKeyAlgoMlkem1024X448:
		return "ML-KEM-1024+X448"
	case packet.PubKeyAlgoMldsa65Ed25519:
		return "ML-DSA-65+Ed25519"
	case packet.PubKeyAlgoMldsa87Ed448:
		return "ML-DSA-87+Ed448"
	case packet.PubKeyAlgoSlhdsaShake128s, packet.PubKeyAlgoSlhdsaShake128f, packet.PubKeyAlgoSlhdsaShake256s:
		return "SLH-DSA"
	}
	return fmt.Sprintf("OpenPGP public-key algorithm %d", a)
}

func detectPGP(name string, data []byte, o Options) *Finding {
	if i := bytes.Index(data, []byte("-----BEGIN PGP ")); i >= 0 {
		blk, err := armor.Decode(bytes.NewReader(data[i:]))
		if err != nil {
			return nil
		}
		var buf bytes.Buffer
		buf.ReadFrom(limitReader(blk.Body, HeadSize))
		data = buf.Bytes()
	}
	if len(data) < 2 || data[0]&0x80 == 0 {
		return nil
	}
	r := packet.NewReader(bytes.NewReader(data))
	var f *Finding
	for i := 0; i < 64; i++ {
		p, err := r.Next()
		if err != nil {
			break
		}
		if f == nil {
			switch first := p.(type) {
			case *packet.EncryptedKey, *packet.SymmetricKeyEncrypted:
				f = &Finding{Format: FormatOpenPGP, Migrate: MigrateWithKey}
			case *packet.PublicKey, *packet.PrivateKey:
				f = &Finding{Format: FormatOpenPGPKey, Migrate: MigrateManual}
			case *packet.Signature:
				f = &Finding{Format: FormatPGPSignature, Migrate: MigrateManual, Advice: adviceReanchor}
			case *packet.OnePassSignature:
				// gpg -s: a signed message (QA SCAN-18).
				f = &Finding{Format: FormatPGPSignature, Migrate: MigrateManual, Advice: adviceReanchor}
				f.add(pgpPubAlgo(first.PubKeyAlgo, 0) + " signature")
				f.KIDs = append(f.KIDs, fmt.Sprintf("%016X", first.KeyId))
				return f
			case *packet.Compressed:
				// gpg -s compresses the signed message; look inside.
				var buf bytes.Buffer
				buf.ReadFrom(limitReader(first.Body, HeadSize))
				return detectPGP(name, buf.Bytes(), o)
			default:
				return nil
			}
		}
		switch p := p.(type) {
		case *packet.Signature:
			if f.Format == FormatPGPSignature {
				f.add(pgpPubAlgo(p.PubKeyAlgo, 0) + " signature")
				if p.IssuerKeyId != nil {
					f.KIDs = append(f.KIDs, fmt.Sprintf("%016X", *p.IssuerKeyId))
				}
				return f
			}
		case *packet.EncryptedKey:
			f.add(pgpPubAlgo(p.Algo, 0))
			if p.KeyId != 0 {
				f.KIDs = append(f.KIDs, fmt.Sprintf("%016X", p.KeyId))
			}
		case *packet.SymmetricKeyEncrypted:
			f.add(pgpCipher(p.CipherFunc))
			f.note("passphrase-encrypted session key")
		case *packet.SymmetricallyEncrypted:
			if p.Version == 2 {
				f.add(pgpCipher(p.Cipher))
			}
			if !p.IntegrityProtected {
				f.note("no integrity protection (legacy SED packet)")
				f.minRisk = max(f.minRisk, algo.RiskHigh)
			}
			return f // encrypted data follows; nothing more to learn
		case *packet.AEADEncrypted:
			return f
		case *packet.PrivateKey:
			bits, _ := p.PublicKey.BitLength()
			f.add(pgpPubAlgo(p.PubKeyAlgo, bits))
			if !p.Encrypted {
				f.Format = FormatOpenPGPKey
				f.note("unencrypted secret key")
				f.label("key_unencrypted", "yes")
				f.minRisk = max(f.minRisk, algo.RiskHigh)
			}
			if !p.IsSubkey {
				f.KIDs = append(f.KIDs, fmt.Sprintf("%016X", p.KeyId))
			}
		case *packet.PublicKey:
			bits, _ := p.BitLength()
			f.add(pgpPubAlgo(p.PubKeyAlgo, bits))
			if !p.IsSubkey {
				f.KIDs = append(f.KIDs, fmt.Sprintf("%016X", p.KeyId))
			}
		}
	}
	return f
}

// ---------------------------------------------------------------- PEM

func detectPEM(name string, data []byte, o Options) *Finding {
	if !bytes.Contains(data, []byte("-----BEGIN ")) {
		return nil
	}
	var f *Finding
	setFormat := func(format string) {
		if f == nil {
			f = &Finding{Format: format, Migrate: MigrateManual}
			return
		}
		rank := map[string]int{FormatPublicKey: 1, FormatCertificate: 2, FormatSSHKey: 3, FormatPrivateKey: 4}
		if rank[format] > rank[f.Format] {
			f.Format = format
		}
	}
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		// A header and footer with no body (documentation, a template, a
		// truncated file) is not a key.
		if len(b.Bytes) == 0 {
			continue
		}
		switch b.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				// Go parses no certificate on a curve it does not support
				// (secp256k1, brainpool): name it from its key instead of
				// dropping it (QA SCAN-9).
				if n := spkiAlgo(certSPKI(b.Bytes)); n != "" {
					setFormat(FormatCertificate)
					f.add(n)
					f.note("certificate Go cannot parse; named from its public key")
				}
				continue
			}
			setFormat(FormatCertificate)
			certInfo(f, c)
		case "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "PRIVATE KEY":
			// A body that is not a DER structure (a placeholder such as
			// REDACTED in documentation) is no key (QA SCAN-6); legacy
			// encrypted PEM bodies are ciphertext and stay.
			if !strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") && !isDERSequence(b.Bytes) {
				continue
			}
			setFormat(FormatPrivateKey)
			privateKeyInfo(f, b)
		case "ENCRYPTED PRIVATE KEY":
			setFormat(FormatPrivateKey)
			f.note("encrypted PKCS#8 private key (algorithm hidden until decrypted)")
			oidScan(f, b.Bytes)
			// The key algorithm is hidden, but private keys in PEM files are
			// RSA or elliptic-curve in practice: quantum-vulnerable until
			// shown otherwise.
			f.addInfo(algo.Info{Name: "private key (algorithm hidden by encryption)", Kind: algo.Unknown, QuantumVulnerable: true, Risk: algo.RiskHigh,
				Advice: "Encrypted private key: decrypt it once to inventory its algorithm; RSA and elliptic-curve keys are quantum-vulnerable."})
			f.minRisk = max(f.minRisk, algo.RiskMedium)
			if f.Advice == "" {
				f.Advice = "Private keys belong in a KMS or HSM; inventory and rotate this key."
			}
		case "OPENSSH PRIVATE KEY":
			setFormat(FormatSSHKey)
			sshKeyInfo(f, b.Bytes)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST": // QA SCAN-18
			if c, err := x509.ParseCertificateRequest(b.Bytes); err == nil {
				setFormat(FormatCSR)
				f.add(keyName(c.PublicKey, c.RawSubjectPublicKeyInfo))
				f.label("subject", c.Subject.String())
				if len(c.DNSNames) > 0 {
					names := c.DNSNames
					if len(names) > 20 {
						names = names[:20]
					}
					f.label("dns_names", strings.Join(names, ","))
				}
			} else if n := spkiAlgo(csrSPKI(b.Bytes)); n != "" {
				setFormat(FormatCSR)
				f.add(n)
			}
		case "X509 CRL": // QA SCAN-18: the issuer signs it
			if c, err := x509.ParseRevocationList(b.Bytes); err == nil {
				setFormat(FormatCRL)
				f.addInfo(signingKey(sigAlgoName(c.SignatureAlgorithm)))
				f.label("issuer", c.Issuer.String())
			}
		case "RSA PUBLIC KEY": // PKCS#1 (QA SCAN-2)
			if k, err := x509.ParsePKCS1PublicKey(b.Bytes); err == nil {
				setFormat(FormatPublicKey)
				f.add(keyAlgo(k))
			}
		case "PUBLIC KEY":
			if k, err := x509.ParsePKIXPublicKey(b.Bytes); err == nil {
				setFormat(FormatPublicKey)
				f.add(keyName(k, b.Bytes))
			} else if n := spkiAlgo(b.Bytes); n != "" {
				setFormat(FormatPublicKey)
				f.add(n)
			}
		case "DH PARAMETERS", "X9.42 DH PARAMETERS":
			// Parameters for a server's DHE key exchange (ssl_dhparam).
			setFormat(FormatDHParams)
			f.add(dhName(b.Bytes))
			f.note("Diffie-Hellman parameters for DHE key exchange")
		case "PKCS7", "CMS":
			if c := detectCMS(name, b.Bytes, o); c != nil {
				return c
			}
		}
	}
	return f
}

// isDERSequence reports whether b is exactly one ASN.1 SEQUENCE.
func isDERSequence(b []byte) bool {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	return err == nil && len(rest) == 0 && v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence
}

func certInfo(f *Finding, c *x509.Certificate) {
	// A certificate whose key usage allows only signing cannot carry key
	// transport (TLS 1.2 RSA key exchange, S/MIME encryption): rate it as
	// a signature key. Without that restriction an RSA key may encrypt,
	// and recorded traffic is exposed (QA SCAN-12).
	const encrypts = x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement
	if name := keyName(c.PublicKey, c.RawSubjectPublicKeyInfo); c.KeyUsage != 0 && c.KeyUsage&encrypts == 0 {
		f.addInfo(signingKey(name))
	} else {
		f.add(name)
	}
	sig := c.SignatureAlgorithm.String()
	switch {
	case strings.Contains(sig, "MD5"):
		f.add("MD5")
	case strings.Contains(sig, "SHA1"):
		f.add("SHA-1")
	}
	if f.Labels["subject"] == "" {
		f.label("subject", c.Subject.String())
		f.label("issuer", c.Issuer.String())
		f.label("not_after", c.NotAfter.UTC().Format(time.RFC3339))
	}
	if time.Now().After(c.NotAfter) {
		f.label("expired", "yes")
		f.note("certificate %s expired on %s", c.Subject.CommonName, c.NotAfter.UTC().Format("2006-01-02"))
		f.minRisk = max(f.minRisk, algo.RiskMedium)
	}
}

// spkiOIDs names public-key algorithms by their SubjectPublicKeyInfo OID,
// for the ones Go's x509 package does not parse.
var spkiOIDs = func() map[string]string {
	m := map[string]string{
		"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
		"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
		"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
		"1.3.101.110":             "X25519",
		"1.3.101.111":             "X448",
		"1.3.101.112":             "Ed25519",
		"1.3.101.113":             "Ed448",
		"1.2.840.10040.4.1":       "DSA",
	}
	// FIPS 205 SLH-DSA parameter sets, 2.16.840.1.101.3.4.3.20 to .31.
	for i, n := range []string{"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
		"SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"} {
		m[fmt.Sprintf("2.16.840.1.101.3.4.3.%d", 20+i)] = "SLH-DSA-" + n
	}
	// IETF composite (post-quantum + classical) signatures and KEMs under
	// id-pkix 1.3.6.1.5.5.7.6: named as hybrids, which they are.
	for i := 37; i <= 54; i++ {
		m[fmt.Sprintf("1.3.6.1.5.5.7.6.%d", i)] = "ML-DSA hybrid"
	}
	for i := 55; i <= 70; i++ {
		m[fmt.Sprintf("1.3.6.1.5.5.7.6.%d", i)] = "ML-KEM hybrid"
	}
	return m
}()

// keyName names a parsed public key, falling back to its SubjectPublicKeyInfo
// for keys Go leaves empty (ML-KEM, SLH-DSA, composites, Ed448, X25519,
// RSA-PSS) or only names by Go type (ML-DSA), so no finding is named
// "<nil>" or "*mldsa.PublicKey" (QA SCAN-1, SCAN-14).
func keyName(k any, rawSPKI []byte) string {
	name := keyAlgo(k)
	if k != nil && !strings.HasPrefix(name, "*") && name != "<nil>" {
		return name
	}
	if n := spkiAlgo(rawSPKI); n != "" {
		return n
	}
	return "unrecognized public key algorithm"
}

// spkiAlgo names the algorithm of a DER SubjectPublicKeyInfo that Go's
// x509 package does not parse, or returns "".
// ecCurves names elliptic curves by OID, those Go supports and the common
// ones it does not.
var ecCurves = map[string]string{
	"1.2.840.10045.3.1.7":   "P-256",
	"1.3.132.0.34":          "P-384",
	"1.3.132.0.35":          "P-521",
	"1.3.132.0.33":          "P-224",
	"1.3.132.0.10":          "secp256k1",
	"1.3.36.3.3.2.8.1.1.7":  "brainpoolP256r1",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
	"1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

// dhOIDs are finite-field Diffie-Hellman keys: PKCS #3 dhKeyAgreement and
// X9.42 dhpublicnumber.
var dhOIDs = map[string]bool{"1.2.840.113549.1.3.1": true, "1.2.840.10046.2.1": true}

// dhName names Diffie-Hellman domain parameters (a SEQUENCE starting with
// the prime p) by the prime's size: DH-2048.
func dhName(params []byte) string {
	var p struct {
		P    *big.Int
		Rest []asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(params, &p); err != nil || p.P == nil || p.P.Sign() <= 0 {
		return "DH"
	}
	return fmt.Sprintf("DH-%d", p.P.BitLen())
}

// certSPKI returns the SubjectPublicKeyInfo of a DER certificate without
// otherwise parsing it, or nil.
func certSPKI(der []byte) []byte {
	var cert struct {
		TBS struct {
			Version  int `asn1:"optional,explicit,default:0,tag:0"`
			Serial   asn1.RawValue
			SigAlg   asn1.RawValue
			Issuer   asn1.RawValue
			Validity asn1.RawValue
			Subject  asn1.RawValue
			SPKI     asn1.RawValue
			Rest     []asn1.RawValue `asn1:"optional"`
		}
		Rest []asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		return nil
	}
	return cert.TBS.SPKI.FullBytes
}

func spkiAlgo(der []byte) string {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return ""
	}
	oid := spki.Algorithm.Algorithm.String()
	if oid == "1.2.840.10045.2.1" { // id-ecPublicKey: named by its curve
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err == nil {
			if n := ecCurves[curve.String()]; n != "" {
				return "ECDSA-" + n
			}
		}
		return "ECDSA"
	}
	if dhOIDs[oid] {
		return dhName(spki.Algorithm.Parameters.FullBytes)
	}
	if oid == "1.2.840.113549.1.1.10" { // RSASSA-PSS: an RSA key, sized from its modulus
		if k, err := x509.ParsePKCS1PublicKey(spki.Key.Bytes); err == nil {
			return fmt.Sprintf("RSA-%d", k.N.BitLen())
		}
		return "RSA"
	}
	return spkiOIDs[oid]
}

func keyAlgo(k any) string {
	switch k := k.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *rsa.PrivateKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name
	case *ecdsa.PrivateKey:
		return "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey, ed25519.PrivateKey:
		return "Ed25519"
	}
	return fmt.Sprintf("%T", k)
}

func privateKeyInfo(f *Finding, b *pem.Block) {
	if strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") {
		f.note("legacy PEM encryption")
		if dek := b.Headers["DEK-Info"]; dek != "" {
			cipher, _, _ := strings.Cut(dek, ",")
			f.add(strings.ReplaceAll(cipher, "DES-EDE3", "3DES"))
		}
		f.add("MD5") // legacy PEM key derivation is MD5-based
		// The key is encrypted, but the PEM type still names its family:
		// report it, so the finding counts as quantum-vulnerable. Its size
		// or curve is inside the ciphertext.
		switch b.Type {
		case "RSA PRIVATE KEY":
			f.add("RSA")
			f.note("RSA key, size hidden by encryption")
		case "EC PRIVATE KEY":
			i := algo.Classify("ECDH")
			i.Name = "EC private key (ECDH or ECDSA)"
			f.addInfo(i)
			f.note("EC key, curve hidden by encryption")
		case "DSA PRIVATE KEY":
			f.add("DSA")
		}
		return
	}
	var name string
	switch b.Type {
	case "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			name = keyAlgo(k)
		}
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			f.addInfo(ecPrivateKey(k.Curve.Params().Name))
		} else if c := sec1Curve(b.Bytes); c != "" { // a curve Go does not support (QA SCAN-10)
			f.addInfo(ecPrivateKey(c))
		}
	case "DSA PRIVATE KEY":
		name = "DSA"
	case "PRIVATE KEY":
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			name = keyAlgo(k)
			if strings.HasPrefix(name, "*") { // a key type with no name here (ML-DSA): name it by its OID (QA SCAN-2)
				if n := pkcs8OIDName(b.Bytes); n != "" {
					name = n
				}
			}
			if ek, ok := k.(*ecdsa.PrivateKey); ok {
				f.addInfo(ecPrivateKey(ek.Curve.Params().Name))
				name = ""
			}
			if _, ok := k.(interface{ Bytes() []byte }); ok && name == "" {
				name = "X25519"
			}
		} else if info, ok := pkcs8Algo(b.Bytes); ok {
			// A key Go does not parse (DSA, Ed448, X448, RSA-PSS, a curve
			// it does not support) named from its AlgorithmIdentifier (QA
			// SCAN-10).
			f.addInfo(info)
		} else {
			oidScan(f, b.Bytes)
		}
	}
	if name != "" {
		f.add(name)
	}
	f.note("unencrypted private key at rest")
	f.label("key_unencrypted", "yes")
	f.minRisk = max(f.minRisk, algo.RiskHigh)
	if f.Advice == "" {
		f.Advice = "Unencrypted private key on disk: move it into a KMS/HSM or encrypt it, then rotate it."
	}
}

// pkcs8Algo names the key of a PKCS#8 PrivateKeyInfo from its algorithm
// identifier, for keys Go does not parse; ok is false for algorithms it
// does not know (post-quantum keys are left to the OID scan).
func pkcs8Algo(der []byte) (algo.Info, bool) {
	var pki struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}
	if _, err := asn1.Unmarshal(der, &pki); err != nil {
		return algo.Info{}, false
	}
	switch oid := pki.Algorithm.Algorithm.String(); oid {
	case "1.2.840.10045.2.1":
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(pki.Algorithm.Parameters.FullBytes, &curve); err == nil && ecCurves[curve.String()] != "" {
			return ecPrivateKey(ecCurves[curve.String()]), true
		}
		return ecPrivateKey("unknown curve"), true
	case "1.2.840.113549.1.1.10": // RSASSA-PSS
		if k, err := x509.ParsePKCS1PrivateKey(pki.Key); err == nil {
			return algo.Classify(fmt.Sprintf("RSA-%d", k.N.BitLen())), true
		}
		return algo.Classify("RSA"), true
	case "1.2.840.10040.4.1", "1.3.101.111", "1.3.101.113":
		return algo.Classify(spkiOIDs[oid]), true
	case "1.2.840.113549.1.3.1", "1.2.840.10046.2.1":
		return algo.Classify(dhName(pki.Algorithm.Parameters.FullBytes)), true
	}
	return algo.Info{}, false
}

// sec1Curve names the curve of a SEC 1 ECPrivateKey, or "".
func sec1Curve(der []byte) string {
	var k struct {
		Version int
		Key     []byte
		Curve   asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		Public  asn1.BitString        `asn1:"optional,explicit,tag:1"`
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return ""
	}
	return ecCurves[k.Curve.String()]
}

// ecPrivateKey describes an EC private key. Unlike a certificate's public
// key, nothing says whether the key signs (ECDSA) or agrees keys (ECDH), so
// it is treated as a key-establishment key: data protected with it must stay
// secret as long as the data does.
func ecPrivateKey(curve string) algo.Info {
	i := algo.Classify("ECDH-" + curve)
	i.Name = "EC " + curve + " private key (ECDH or ECDSA)"
	return i
}

func sshKeyInfo(f *Finding, b []byte) {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return
	}
	r := b[len(magic):]
	str := func() []byte {
		if len(r) < 4 {
			return nil
		}
		n := binary.BigEndian.Uint32(r)
		if int(n) > len(r)-4 {
			r = nil
			return nil
		}
		s := r[4 : 4+n]
		r = r[4+n:]
		return s
	}
	cipher := string(str())
	str() // kdf name
	str() // kdf options
	if len(r) < 4 {
		return
	}
	r = r[4:] // number of keys
	pub := str()
	pr := pub
	keyType := ""
	if len(pr) >= 4 {
		n := binary.BigEndian.Uint32(pr)
		if int(n) <= len(pr)-4 {
			keyType = string(pr[4 : 4+n])
		}
	}
	// SSH keys only sign (user and host authentication): rated as
	// signatures, which harvest-now-decrypt-later does not reach (QA SCAN-12).
	sk := strings.HasPrefix(keyType, "sk-")
	switch {
	case keyType == "ssh-rsa":
		f.addInfo(signingKey(sshRSAName(pr)))
	case keyType == "ssh-ed25519", keyType == "sk-ssh-ed25519@openssh.com":
		f.addInfo(signingKey("Ed25519"))
	case strings.HasPrefix(keyType, "ecdsa-sha2-nistp"), strings.HasPrefix(keyType, "sk-ecdsa-sha2-nistp"):
		// sk-ecdsa-sha2-nistp256@openssh.com is ECDSA-P256 (QA SCAN-19).
		curve, _, _ := strings.Cut(keyType[strings.Index(keyType, "nistp")+len("nistp"):], "@")
		f.addInfo(signingKey("ECDSA-P" + curve))
	case keyType == "ssh-dss":
		f.add("DSA")
	case keyType != "":
		f.add(keyType)
	}
	if sk {
		// A FIDO key file holds a handle; the private key never leaves the
		// security key, so nothing secret is at rest here (QA SCAN-19).
		f.note("FIDO security-key handle (%s): the private key stays on the token", keyType)
		return
	}
	if cipher == "none" {
		f.note("unencrypted private key at rest")
		f.label("key_unencrypted", "yes")
		f.minRisk = max(f.minRisk, algo.RiskHigh)
		f.Advice = "Unencrypted SSH private key: protect it with a passphrase or a hardware token, then rotate it."
	} else {
		f.add(strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(cipher, "aes256", "AES-256"), "aes128", "AES-128")))
		f.note("passphrase-protected (%s)", cipher)
	}
}

// signingKey classifies a key that can only sign: its quantum exposure is
// forgery, not decryption of recorded data, so the long-secrecy rule does
// not raise it (QA SCAN-12).
func signingKey(name string) algo.Info {
	i := algo.Classify(name)
	if i.Kind == algo.Asymmetric {
		i.Kind = algo.Signature
		if i.Risk < algo.RiskCritical {
			i.Advice = "Quantum-vulnerable signature: plan a move to ML-DSA or a hybrid signature."
		}
	}
	return i
}

// sshRSAName names an ssh-rsa public key blob with its modulus size.
func sshRSAName(blob []byte) string {
	var parts [][]byte
	for range 3 { // key type, e, n
		if len(blob) < 4 {
			return "RSA"
		}
		n := binary.BigEndian.Uint32(blob)
		if int(n) > len(blob)-4 {
			return "RSA"
		}
		parts, blob = append(parts, blob[4:4+n]), blob[4+n:]
	}
	return fmt.Sprintf("RSA-%d", new(big.Int).SetBytes(parts[2]).BitLen())
}

// ---------------------------------------------------------------- CMS & OIDs

type oidName struct {
	der  []byte
	name string
}

var knownOIDs = func() []oidName {
	m := []struct {
		oid  asn1.ObjectIdentifier
		name string
	}{
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, "RSA"},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}, "RSA-OAEP"},
		// ECDH key agreement: X9.63 SHA-1 KDF (OpenSSL's CMS default) and
		// SEC 1 SHA-2 KDFs, standard and cofactor (QA SCAN-4).
		{asn1.ObjectIdentifier{1, 3, 133, 16, 840, 63, 0, 2}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 133, 16, 840, 63, 0, 3}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 0}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 0}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 1}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 2}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 11, 3}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 1}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 2}, "ECDH"},
		{asn1.ObjectIdentifier{1, 3, 132, 1, 14, 3}, "ECDH"},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 5}, "Diffie-Hellman"},
		{asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, "ECDSA"},
		{asn1.ObjectIdentifier{1, 3, 101, 110}, "X25519"},
		{asn1.ObjectIdentifier{1, 3, 101, 112}, "Ed25519"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}, "ML-KEM-512"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, "ML-KEM-768"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}, "ML-KEM-1024"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, "ML-DSA-44"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, "ML-DSA-65"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, "ML-DSA-87"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}, "AES-128-CBC"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}, "AES-192-CBC"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, "AES-256-CBC"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}, "AES-128-GCM"},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}, "AES-256-GCM"},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}, "3DES"},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}, "RC2"},
		{asn1.ObjectIdentifier{1, 3, 14, 3, 2, 7}, "DES-CBC"},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}, "3DES"}, // pbeWithSHAAnd3-KeyTripleDES-CBC
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}, "RC2"},  // pbeWithSHAAnd40BitRC2-CBC
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 1}, "RC4"},  // pbeWithSHAAnd128BitRC4
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 3}, "DES-CBC"},  // pbeWithMD5AndDES-CBC
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}, "MD5"},
	}
	out := make([]oidName, 0, len(m))
	for _, e := range m {
		der, _ := asn1.Marshal(e.oid)
		out = append(out, oidName{der, e.name})
	}
	return out
}()

// oidScan adds every known algorithm OID found in DER data. It is a robust
// best-effort alternative to a full CMS/PKCS#12 parser.
func oidScan(f *Finding, der []byte) int {
	seen := map[string]bool{}
	n := 0
	for _, o := range knownOIDs {
		if bytes.Contains(der, o.der) && !seen[o.name] {
			seen[o.name] = true
			f.add(o.name)
			n++
		}
	}
	return n
}

var (
	oidSignedDER, _        = asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
	oidEnvelopedDER, _     = asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3})
	oidAuthEnvelopedDER, _ = asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23})
)

// smimeSigPart finds the Content-Type header of a detached signature part
// (not the protocol= parameter of the multipart/signed header).
var smimeSigPart = regexp.MustCompile(`(?im)^content-type:\s*application/(x-)?pkcs7-signature`)

func detectCMS(name string, data []byte, o Options) *Finding {
	// A detached signature (multipart/signed): the signature is its own
	// base64 MIME part (QA SCAN-18).
	if loc := smimeSigPart.FindIndex(data); loc != nil && bytes.Contains(data[:loc[0]], []byte("multipart/signed")) {
		i := loc[0]
		part := data[i:]
		if j := bytes.Index(part, []byte("\r\n\r\n")); j >= 0 {
			part = part[j+4:]
		} else if j := bytes.Index(part, []byte("\n\n")); j >= 0 {
			part = part[j+2:]
		} else {
			return nil
		}
		if j := bytes.Index(part, []byte("\n--")); j >= 0 {
			part = part[:j]
		}
		dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(part)), ""))
		if err != nil {
			return nil
		}
		return detectCMS(name, dec, o)
	}
	if bytes.Contains(data, []byte("application/pkcs7-mime")) || bytes.Contains(data, []byte("application/x-pkcs7-mime")) {
		body := data
		if i := bytes.Index(data, []byte("\r\n\r\n")); i >= 0 {
			body = data[i+4:]
		} else if i := bytes.Index(data, []byte("\n\n")); i >= 0 {
			body = data[i+2:]
		}
		dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
		if err != nil {
			return nil
		}
		data = dec
	}
	if len(data) < 16 || data[0] != 0x30 {
		return nil
	}
	head := data[:min(len(data), 32)]
	if bytes.Contains(head, oidSignedDER) {
		f := &Finding{Format: FormatCMSSignature, Migrate: MigrateManual, Advice: adviceReanchor}
		oidScan(f, data)
		// A signed message encrypts nothing: ciphers in it come from the
		// SMIMECapabilities attribute, which only lists what the sender
		// can read, so they are not findings (QA SCAN-3).
		kept := f.Algorithms[:0]
		for _, a := range f.Algorithms {
			if a.Kind == algo.Symmetric {
				continue
			}
			if a.Kind == algo.Asymmetric && a.QuantumVulnerable {
				a.Kind = algo.Signature // RSA here signs, it does not encrypt
			}
			kept = append(kept, a)
		}
		f.Algorithms = kept
		if len(f.Algorithms) == 0 {
			f.note("algorithms not recognized")
			f.minRisk = algo.RiskMedium
		}
		return f
	}
	if !bytes.Contains(head, oidEnvelopedDER) && !bytes.Contains(head, oidAuthEnvelopedDER) {
		return nil
	}
	f := &Finding{Format: FormatCMS, Migrate: MigrateWithKey}
	if oidScan(f, data) == 0 {
		f.note("algorithms not recognized")
		f.minRisk = algo.RiskMedium
	}
	// In enveloped data an EC public key is the key-agreement key, not a
	// signature key: with ECDH found, do not also report it as ECDSA.
	hasECDH := false
	for _, a := range f.Algorithms {
		hasECDH = hasECDH || a.Name == "ECDH"
	}
	if hasECDH {
		kept := f.Algorithms[:0]
		for _, a := range f.Algorithms {
			if a.Name != "ECDSA" {
				kept = append(kept, a)
			}
		}
		f.Algorithms = kept
	}
	return f
}

// ---------------------------------------------------------------- misc formats

func detectOpenSSL(_ string, data []byte, _ Options) *Finding {
	if !bytes.HasPrefix(data, []byte("Salted__")) || len(data) < 16 {
		return nil
	}
	f := &Finding{Format: FormatOpenSSL, Migrate: MigrateWithKey}
	// The format records neither the cipher nor the key derivation: say so
	// rather than assert EVP_BytesToKey (QA SCAN-21).
	f.addInfo(algo.Info{Name: "OpenSSL password KDF (not recorded: EVP_BytesToKey unless -pbkdf2 was used)", Kind: algo.Hash, Risk: algo.RiskMedium,
		Advice: "Password-encrypted with `openssl enc`: the file records neither the cipher nor the key derivation (the legacy EVP_BytesToKey unless -pbkdf2 was used). Re-encrypt with Rewrap."})
	f.note("password-based; cipher not recorded in the file")
	return f
}

func detectZip(_ string, data []byte, _ Options) *Finding {
	if len(data) < 30 || !bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return nil
	}
	flags := binary.LittleEndian.Uint16(data[6:])
	if flags&1 == 0 {
		return nil
	}
	f := &Finding{Format: FormatZip, Migrate: MigrateWithKey}
	if binary.LittleEndian.Uint16(data[8:]) == 99 {
		name := "WinZip AES"
		nameLen, extraLen := int(binary.LittleEndian.Uint16(data[26:])), int(binary.LittleEndian.Uint16(data[28:]))
		if end := 30 + nameLen + extraLen; end <= len(data) {
			switch zipAESStrength(data[30+nameLen : end]) {
			case 1:
				name = "WinZip AES-128"
			case 2:
				name = "WinZip AES-192"
			case 3:
				name = "WinZip AES-256"
			}
		}
		f.add(name)
		f.note("%s encryption (password-based)", name)
	} else {
		f.add("ZipCrypto")
		f.note("traditional PKWARE encryption: broken by known-plaintext attacks")
	}
	return f
}

// zipAESStrength reads the WinZip AES extra field (0x9901): 1, 2 or 3 for
// AES-128, -192, -256; 0 if absent.
func zipAESStrength(extra []byte) byte {
	for len(extra) >= 4 {
		id, n := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		if 4+n > len(extra) {
			return 0
		}
		if id == 0x9901 && n >= 7 {
			return extra[8]
		}
		extra = extra[4+n:]
	}
	return 0
}

func detectJKS(_ string, data []byte, _ Options) *Finding {
	if len(data) < 8 {
		return nil
	}
	var kind string
	switch binary.BigEndian.Uint32(data) {
	case 0xFEEDFEED:
		kind = "JKS"
	case 0xCECECECE:
		kind = "JCEKS"
	default:
		return nil
	}
	f := &Finding{Format: FormatJKS, Migrate: MigrateManual}
	f.addInfo(algo.Info{Name: kind + " key protection", Kind: algo.Symmetric, Risk: algo.RiskHigh,
		Advice: "Legacy Java keystore with weak (SHA-1/3DES-based) key protection: convert to PKCS#12 with AES-256, or move keys to a KMS/HSM."})
	f.note("%s keystore", kind)
	// Certificates are stored in the clear, so the key types are visible.
	for _, c := range jksCertificates(data) {
		certInfo(f, c)
	}
	return f
}

// jksCertificates returns the certificates in a JKS or JCEKS keystore:
// trusted certificate entries and the chains of private key entries. It
// stops quietly at anything it does not understand (secret key entries in
// JCEKS are Java-serialized).
func jksCertificates(data []byte) []*x509.Certificate {
	r := bytes.NewReader(data[8:])
	var out []*x509.Certificate
	read := func(n int) ([]byte, bool) {
		if n < 0 || n > r.Len() {
			return nil, false
		}
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err == nil
	}
	readU16 := func() (int, bool) {
		b, ok := read(2)
		if !ok {
			return 0, false
		}
		return int(binary.BigEndian.Uint16(b)), true
	}
	readU32 := func() (int, bool) {
		b, ok := read(4)
		if !ok {
			return 0, false
		}
		return int(binary.BigEndian.Uint32(b)), true
	}
	readCert := func() bool {
		n, ok := readU16() // certificate type, e.g. "X.509"
		if !ok {
			return false
		}
		if _, ok := read(n); !ok {
			return false
		}
		n, ok = readU32()
		if !ok {
			return false
		}
		der, ok := read(n)
		if !ok {
			return false
		}
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, c)
		}
		return true
	}
	count, ok := readU32()
	if !ok {
		return nil
	}
	for i := 0; i < count && i < 1000; i++ {
		tag, ok := readU32()
		if !ok {
			break
		}
		n, ok := readU16() // alias
		if !ok {
			break
		}
		if _, ok := read(n + 8); !ok { // alias and timestamp
			break
		}
		switch tag {
		case 1: // private key: protected key, then the certificate chain
			n, ok := readU32()
			if !ok {
				return out
			}
			if _, ok := read(n); !ok {
				return out
			}
			chain, ok := readU32()
			if !ok {
				return out
			}
			for j := 0; j < chain && j < 20; j++ {
				if !readCert() {
					return out
				}
			}
		case 2: // trusted certificate
			if !readCert() {
				return out
			}
		default:
			return out
		}
	}
	return out
}

func detectDERCert(_ string, data []byte, _ Options) *Finding {
	// SEQUENCE with a short (0x81, under 256 bytes) or two-byte (0x82)
	// length; certificates over 64 KiB do not occur in practice.
	if len(data) < 64 || data[0] != 0x30 || (data[1] != 0x81 && data[1] != 0x82) {
		return nil
	}
	var n int
	if data[1] == 0x81 {
		n = int(data[2]) + 3
	} else {
		n = int(binary.BigEndian.Uint16(data[2:])) + 4
	}
	if n > len(data) {
		return nil
	}
	c, err := x509.ParseCertificate(data[:n])
	if err != nil {
		if a := spkiAlgo(certSPKI(data[:n])); a != "" { // a curve Go does not support (QA SCAN-9)
			f := &Finding{Format: FormatCertificate, Migrate: MigrateManual}
			f.add(a)
			f.note("certificate Go cannot parse; named from its public key")
			return f
		}
		return nil
	}
	f := &Finding{Format: FormatCertificate, Migrate: MigrateManual}
	certInfo(f, c)
	return f
}

// detectDERKey finds unencrypted private keys stored as DER (PKCS#8,
// PKCS#1 or SEC 1), as Java and many cloud tools write them.
func detectDERKey(name string, data []byte, o Options) *Finding {
	if len(data) < 32 || data[0] != 0x30 {
		return nil
	}
	n := derLength(data)
	if n <= 0 || n > len(data) || n > 64<<10 {
		return nil
	}
	der := data[:n]
	var typ string
	switch {
	case parses(x509.ParsePKCS8PrivateKey, der):
		typ = "PRIVATE KEY"
	case parses(x509.ParsePKCS1PrivateKey, der):
		typ = "RSA PRIVATE KEY"
	case parses(x509.ParseECPrivateKey, der):
		typ = "EC PRIVATE KEY"
	case knownPKCS8(der):
		// ML-KEM and ML-DSA keys in the forms Go does not parse
		// (expanded, seed and expanded both) (QA SCAN-2).
		typ = "PRIVATE KEY"
	case encryptedPKCS8(der):
		typ = "ENCRYPTED PRIVATE KEY"
	default:
		// A DER SubjectPublicKeyInfo: a public key file (QA SCAN-2).
		if n := publicKeyName(der); n != "" {
			f := &Finding{Format: FormatPublicKey, Migrate: MigrateManual}
			f.add(n)
			return f
		}
		return nil
	}
	if typ == "ENCRYPTED PRIVATE KEY" {
		return detectPEM(name, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), o)
	}
	f := &Finding{Format: FormatPrivateKey, Migrate: MigrateManual}
	privateKeyInfo(f, &pem.Block{Type: typ, Bytes: der})
	return f
}

// knownPKCS8 reports whether der is a PKCS#8 / OneAsymmetricKey structure
// whose algorithm is one this scanner names.
func knownPKCS8(der []byte) bool {
	var k struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
		Attrs     asn1.RawValue `asn1:"optional,tag:0"`
		Public    asn1.RawValue `asn1:"optional,tag:1"`
	}
	rest, err := asn1.Unmarshal(der, &k)
	return err == nil && len(rest) == 0 && k.Version <= 1 && spkiOIDs[k.Algorithm.Algorithm.String()] != ""
}

// pkcs8OIDName names a PKCS#8 key by its algorithm OID, or returns "".
func pkcs8OIDName(der []byte) string {
	var k struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return ""
	}
	return spkiOIDs[k.Algorithm.Algorithm.String()]
}

// encryptedPKCS8 reports whether der is an EncryptedPrivateKeyInfo under a
// PKCS#5 or PKCS#12 password-based scheme.
func encryptedPKCS8(der []byte) bool {
	var k struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	rest, err := asn1.Unmarshal(der, &k)
	if err != nil || len(rest) != 0 || len(k.Data) == 0 {
		return false
	}
	oid := k.Algorithm.Algorithm.String()
	return strings.HasPrefix(oid, "1.2.840.113549.1.5.") || strings.HasPrefix(oid, "1.2.840.113549.1.12.1.")
}

// publicKeyName names a DER SubjectPublicKeyInfo, or returns "".
func publicKeyName(der []byte) string {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &spki); err != nil || len(rest) != 0 || spki.Key.BitLength == 0 {
		return ""
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		return keyName(k, der)
	}
	return spkiAlgo(der)
}

func parses[T any](parse func([]byte) (T, error), der []byte) bool {
	_, err := parse(der)
	return err == nil
}

// derLength returns the length of the DER element at the start of data,
// header included, or 0.
func derLength(data []byte) int {
	if len(data) < 2 {
		return 0
	}
	l := int(data[1])
	if l < 0x80 {
		return l + 2
	}
	k := l & 0x7f
	if k == 0 || k > 3 || len(data) < 2+k {
		return 0
	}
	l = 0
	for _, b := range data[2 : 2+k] {
		l = l<<8 | int(b)
	}
	return l + 2 + k
}

// PKCS#12 bag types (RFC 7292): a private key, encrypted or not.
var (
	oidKeyBag         = []byte{0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01}
	oidShroudedKeyBag = []byte{0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02}
)

// pkcs7Data and pkcs7SignedData are the content types a PFX wraps.
var (
	oidPKCS7Data, _       = asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
	oidPKCS7SignedData, _ = asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
)

// looksLikePFX recognizes PKCS#12 by structure: SEQUENCE { INTEGER 3,
// SEQUENCE { pkcs7-data or signedData, ... } }.
func looksLikePFX(data []byte) bool {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(data, &outer); err != nil || outer.Tag != asn1.TagSequence {
		return false
	}
	var version int
	rest, err := asn1.Unmarshal(outer.Bytes, &version)
	if err != nil || version != 3 {
		return false
	}
	var auth asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &auth); err != nil || auth.Tag != asn1.TagSequence {
		return false
	}
	return bytes.HasPrefix(auth.Bytes, oidPKCS7Data) || bytes.HasPrefix(auth.Bytes, oidPKCS7SignedData)
}

func detectPKCS12(name string, data []byte, _ Options) *Finding {
	ext := strings.ToLower(filepath.Ext(name))
	if len(data) < 4 || data[0] != 0x30 || ((ext != ".p12" && ext != ".pfx") && !looksLikePFX(data)) {
		return nil
	}
	f := &Finding{Format: FormatPKCS12, Migrate: MigrateManual}
	oidScan(f, data)
	f.minRisk = algo.RiskMedium
	// Say only what the file shows (QA SCAN-20): a shrouded key bag is an
	// encrypted private key, a plain key bag an unencrypted one; with
	// neither, the contents are encrypted and nothing says keys are there.
	switch {
	case bytes.Contains(data, oidKeyBag):
		f.note("keystore with an unencrypted private key (no key encryption)")
		f.label("key_unencrypted", "yes")
		f.minRisk = algo.RiskHigh
		f.Advice = "The keystore's private key is not encrypted: re-export it with AES-256 (PBES2) or move the key into a KMS/HSM, then rotate it."
	case bytes.Contains(data, oidShroudedKeyBag):
		f.note("password-protected keystore (contains private keys)")
		// As for encrypted PKCS#8: the key type is hidden by the password,
		// but keys in PKCS#12 files are RSA or elliptic-curve in practice.
		f.addInfo(algo.Info{Name: "private key (algorithm hidden by encryption)", Kind: algo.Unknown, QuantumVulnerable: true, Risk: algo.RiskHigh,
			Advice: "Encrypted private key: open the keystore once to inventory its algorithm; RSA and elliptic-curve keys are quantum-vulnerable."})
		f.Advice = "Keystores with private keys: re-export with AES-256 (PBES2) or move the keys into a KMS/HSM."
	default:
		f.note("password-protected keystore; no private key visible, contents encrypted (certificates' algorithms hidden)")
		f.Advice = "Open the keystore once to inventory the certificates it holds; re-export it with AES-256 (PBES2)."
	}
	return f
}

type jweHeader struct {
	Alg string `json:"alg"`
	Enc string `json:"enc"`
}

func detectJWE(_ string, data []byte, _ Options) *Finding {
	s := strings.TrimSpace(string(data))
	var hdrs []jweHeader
	switch {
	case strings.Count(s, ".") == 4 && !strings.ContainsAny(s, " \n{"):
		raw, err := base64.RawURLEncoding.DecodeString(strings.SplitN(s, ".", 2)[0])
		if err != nil {
			return nil
		}
		var h jweHeader
		if json.Unmarshal(raw, &h) != nil || h.Alg == "" || h.Enc == "" {
			return nil
		}
		hdrs = append(hdrs, h)
	case strings.HasPrefix(s, "{") && strings.Contains(s, `"ciphertext"`):
		var j struct {
			Protected  string                       `json:"protected"`
			Header     jweHeader                    `json:"header"`
			Recipients []struct{ Header jweHeader } `json:"recipients"`
		}
		if json.Unmarshal([]byte(s), &j) != nil {
			return nil
		}
		var prot jweHeader
		if raw, err := base64.RawURLEncoding.DecodeString(j.Protected); err == nil {
			json.Unmarshal(raw, &prot)
		}
		for _, r := range j.Recipients {
			h := r.Header
			if h.Alg == "" {
				h.Alg = prot.Alg
			}
			h.Enc = prot.Enc
			hdrs = append(hdrs, h)
		}
		if len(hdrs) == 0 {
			alg := j.Header.Alg
			if alg == "" {
				alg = prot.Alg
			}
			hdrs = append(hdrs, jweHeader{Alg: alg, Enc: prot.Enc})
		}
		if hdrs[0].Enc == "" {
			return nil
		}
	default:
		return nil
	}
	f := &Finding{Format: FormatJWE, Migrate: MigrateWithKey}
	for _, h := range hdrs {
		jweAlg(f, h.Alg)
	}
	f.add(jweEnc(hdrs[0].Enc))
	return f
}

func jweAlg(f *Finding, alg string) {
	switch {
	case alg == "RSA1_5":
		f.addInfo(algo.Info{Name: "RSA-PKCS1v1.5 (RSA1_5)", Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskCritical,
			Advice: "RSA1_5 key transport is vulnerable to padding-oracle attacks today and to quantum attacks later: replace it."})
	case strings.HasPrefix(alg, "RSA-OAEP"):
		f.add("RSA-OAEP")
	case strings.HasPrefix(alg, "ECDH-ES"):
		f.add("ECDH-ES")
	case alg == "dir":
		f.note("direct symmetric key")
	case strings.HasPrefix(alg, "PBES2"):
		f.note("password-based (PBES2)")
		_, kw, _ := strings.Cut(alg, "+")
		f.add(jweEnc(kw))
	case strings.HasPrefix(alg, "A") && strings.Contains(alg, "KW"):
		f.add(jweEnc(alg))
	default:
		f.add(alg)
	}
}

func jweEnc(e string) string {
	r := strings.NewReplacer("A128", "AES-128-", "A192", "AES-192-", "A256", "AES-256-")
	return strings.TrimSuffix(r.Replace(e), "-")
}

func limitReader(r interface{ Read([]byte) (int, error) }, n int64) *limited {
	return &limited{r: r, n: n}
}

type limited struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("limit")
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// applyFormatPolicy flags OpenPGP and age files that do not meet an
// OpenPGP or age target policy, with the command that upgrades them.
func applyFormatPolicy(f *Finding, o Options) {
	if o.Policies == nil || o.Target == "" {
		return
	}
	p, ok := o.Policies.Get(o.Target)
	if !ok {
		return
	}
	format := p.EffectiveFormat()
	match := (format == policy.FormatOpenPGP && f.Format == FormatOpenPGP) || (format == policy.FormatAge && f.Format == FormatAge)
	if !match {
		return
	}
	for _, a := range f.Algorithms {
		if a.QuantumVulnerable {
			f.note("not compliant with %q: classical recipients", o.Target)
			f.Advice = fmt.Sprintf("Run `rewrap migrate --policy %s` to upgrade it in place (same format, post-quantum keys).", o.Target)
			if f.minRisk < algo.RiskLow {
				f.minRisk = algo.RiskLow
			}
			return
		}
	}
}
