package scan

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf16"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// Formats added after the QA review (QA SCAN-18): age identities, PuTTY
// keys, OpenSSH public keys and certificates, 7z AES archives and UTF-16
// PEM. CSRs, CRLs, detached S/MIME signatures and gpg -s messages are in
// detectPEM, detectCMS and detectPGP.

// sshKeyTypes maps SSH key and certificate type names to algorithms.
var sshKeyTypes = map[string]string{
	"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "Ed25519", "ssh-ed448": "Ed448",
	"ecdsa-sha2-nistp256": "ECDSA-P256", "ecdsa-sha2-nistp384": "ECDSA-P384", "ecdsa-sha2-nistp521": "ECDSA-P521",
	"sk-ssh-ed25519@openssh.com": "Ed25519", "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-P256",
}

// sshTypeName names an SSH key type, certificates included; ok is false
// for a type that is not a key.
func sshTypeName(t string) (name string, cert, ok bool) {
	if base, found := strings.CutSuffix(t, "-cert-v01@openssh.com"); found {
		n, ok := sshKeyTypes[base]
		if !ok {
			n, ok = sshKeyTypes[base+"@openssh.com"]
		}
		return n, true, ok
	}
	n, ok := sshKeyTypes[t]
	return n, false, ok
}

// detectAgeIdentity finds age identity files: plaintext secret keys.
func detectAgeIdentity(_ string, data []byte, _ Options) *Finding {
	if !bytes.Contains(data, []byte("AGE-SECRET-KEY-")) {
		return nil
	}
	var f *Finding
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		var name string
		switch {
		case strings.HasPrefix(line, "AGE-SECRET-KEY-PQ-1"):
			name = "ML-KEM-768+X25519"
		case strings.HasPrefix(line, "AGE-SECRET-KEY-1"):
			name = "X25519"
		default:
			continue
		}
		if f == nil {
			f = &Finding{Format: FormatAgeIdentity, Migrate: MigrateManual}
			f.note("age identity: a secret key in plaintext")
			f.label("key_unencrypted", "yes")
			f.minRisk = algo.RiskHigh
			f.Advice = "Plaintext age identity: keep it in a password manager, a hardware token (age-plugin-yubikey) or a KMS, encrypt it with a passphrase (age -p), and rotate it if it was exposed."
		}
		if !slicesHas(f.Algorithms, name) {
			f.add(name)
		}
	}
	return f
}

func slicesHas(as []algo.Info, name string) bool {
	for _, a := range as {
		if a.Name == name {
			return true
		}
	}
	return false
}

// detectPuTTY finds PuTTY private key files (.ppk versions 2 and 3).
func detectPuTTY(_ string, data []byte, _ Options) *Finding {
	if !bytes.HasPrefix(data, []byte("PuTTY-User-Key-File-")) {
		return nil
	}
	headers := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var pub string
	for i, line := range lines {
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		headers[k] = v
		if k == "Public-Lines" {
			for _, l := range lines[i+1:] {
				if strings.Contains(l, ": ") {
					break
				}
				pub += strings.TrimSpace(l)
			}
		}
	}
	typ := headers["PuTTY-User-Key-File-2"] + headers["PuTTY-User-Key-File-3"]
	name, _, ok := sshTypeName(typ)
	if !ok {
		return nil
	}
	if name == "RSA" {
		if blob, err := base64.StdEncoding.DecodeString(pub); err == nil {
			name = sshRSAName(blob)
		}
	}
	f := &Finding{Format: FormatPuTTY, Migrate: MigrateManual}
	f.addInfo(signingKey(name))
	if enc := headers["Encryption"]; enc == "none" {
		f.note("unencrypted private key at rest")
		f.label("key_unencrypted", "yes")
		f.minRisk = algo.RiskHigh
		f.Advice = "Unencrypted PuTTY key: protect it with a passphrase (PuTTYgen), then rotate it."
	} else if enc != "" {
		f.note("passphrase-protected (%s)", enc)
	}
	return f
}

// detectSSHPublic finds OpenSSH public keys, authorized_keys files and SSH
// certificates: lines of "<type> <base64 blob>", the blob starting with
// the same type. The first key line must come first in the file, so a
// document that quotes a key further down is left alone.
func detectSSHPublic(_ string, data []byte, _ Options) *Finding {
	if !isText(data) {
		return nil
	}
	var f *Finding
	for n, line := range strings.Split(string(data), "\n") {
		if n >= 1000 {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, cert, ok := sshPublicLine(line)
		if !ok {
			if f == nil {
				return nil // the file does not start with a key
			}
			continue
		}
		if f == nil {
			f = &Finding{Format: FormatSSHPublic, Migrate: MigrateManual}
		}
		if cert {
			f.Format = FormatSSHCert
		}
		if !slicesHas(f.Algorithms, name) {
			f.addInfo(signingKey(name))
		}
	}
	return f
}

// sshPublicLine reads one authorized_keys or .pub line, options allowed
// before the key type.
func sshPublicLine(line string) (name string, cert, ok bool) {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields) && i < 2; i++ {
		n, c, known := sshTypeName(fields[i])
		if !known {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil || len(blob) < 4+len(fields[i]) || string(blob[4:4+len(fields[i])]) != fields[i] {
			return "", false, false
		}
		if n == "RSA" && !c {
			n = sshRSAName(blob)
		}
		return n, c, true
	}
	return "", false, false
}

// 7z: the signature, and the AES-256 + SHA-256 coder ID (06 F1 07 01).
var (
	sevenZipMagic = []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}
	sevenZipAES   = []byte{0x06, 0xF1, 0x07, 0x01}
)

// detect7z finds 7z archives encrypted with AES-256. The coder list is
// read where it is stored uncompressed (small archives, and encrypted
// headers); a large archive with a compressed header is not identified.
func detect7z(_ string, data []byte, _ Options) *Finding {
	if !bytes.HasPrefix(data, sevenZipMagic) || !bytes.Contains(data[32:], sevenZipAES) {
		return nil
	}
	f := &Finding{Format: Format7z, Migrate: MigrateManual}
	f.add("AES-256")
	f.note("7z AES-256 (key from a password with SHA-256)")
	return f
}

// detectUTF16 reads PEM written as UTF-16 (Windows tools, PowerShell
// redirection) by converting it and looking again.
func detectUTF16(name string, data []byte, o Options) *Finding {
	le := bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte("-\x00-\x00-\x00-\x00-\x00"))
	be := bytes.HasPrefix(data, []byte{0xFE, 0xFF}) || bytes.HasPrefix(data, []byte("\x00-\x00-\x00-\x00-\x00-"))
	if !le && !be || len(data) < 64 {
		return nil
	}
	u := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		if le {
			u = append(u, uint16(data[i])|uint16(data[i+1])<<8)
		} else {
			u = append(u, uint16(data[i])<<8|uint16(data[i+1]))
		}
	}
	text := []byte(strings.TrimPrefix(string(utf16.Decode(u)), "\uFEFF"))
	if !bytes.Contains(text, []byte("-----BEGIN ")) {
		return nil
	}
	f := detectPEM(name, text, o)
	if f != nil {
		f.note("UTF-16 text")
	}
	return f
}

// csrSPKI returns the SubjectPublicKeyInfo of a certificate request
// without otherwise parsing it, or nil.
func csrSPKI(der []byte) []byte {
	var csr struct {
		Info struct {
			Version int
			Subject asn1.RawValue
			SPKI    asn1.RawValue
			Rest    []asn1.RawValue `asn1:"optional"`
		}
		Rest []asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(der, &csr); err != nil {
		return nil
	}
	return csr.Info.SPKI.FullBytes
}

// sigAlgoName names a signature algorithm for classification.
func sigAlgoName(a x509.SignatureAlgorithm) string {
	if a == x509.UnknownSignatureAlgorithm {
		return "unknown signature algorithm"
	}
	return a.String()
}

// ---------------------------------------------------------------- JWK

type jwk struct {
	Kty  string `json:"kty"`
	Crv  string `json:"crv"`
	Alg  string `json:"alg"`
	Kid  string `json:"kid"`
	N    string `json:"n"`
	D    string `json:"d"`
	Priv string `json:"priv"` // AKP (ML-DSA) private key
}

// detectJWK reports JSON Web Keys and key sets (RFC 7517): a private key
// (RSA "d", EC and OKP "d", ML-DSA "priv") as an unencrypted private key,
// public keys as public keys, labelled jwk.
func detectJWK(_ string, data []byte, _ Options) *Finding {
	t := bytes.TrimSpace(data)
	if len(t) == 0 || t[0] != '{' || !bytes.Contains(t, []byte(`"kty"`)) {
		return nil
	}
	var set struct {
		Keys []jwk `json:"keys"`
		jwk
	}
	if json.Unmarshal(t, &set) != nil {
		return nil
	}
	keys := set.Keys
	if set.Kty != "" {
		keys = append(keys, set.jwk)
	}
	var f *Finding
	private := false
	for _, k := range keys {
		name := jwkAlgo(k)
		if name == "" {
			continue // a symmetric ("oct") or unknown key
		}
		if f == nil {
			f = &Finding{Format: FormatPublicKey, Migrate: MigrateManual}
			f.label("jwk", "yes")
		}
		isPriv := k.D != "" || k.Priv != ""
		if isPriv && k.Kty == "EC" {
			f.addInfo(ecPrivateKey(k.Crv))
		} else {
			f.add(name)
		}
		if isPriv {
			private = true
		}
		if k.Kid != "" && len(f.KIDs) < 20 {
			f.KIDs = append(f.KIDs, k.Kid)
		}
	}
	if f == nil {
		return nil
	}
	if private {
		f.Format = FormatPrivateKey
		f.note("unencrypted private key at rest (JSON Web Key)")
		f.label("key_unencrypted", "yes")
		f.minRisk = max(f.minRisk, algo.RiskHigh)
		f.Advice = "Unencrypted private key on disk: move it into a KMS/HSM or encrypt it, then rotate it."
	}
	if len(keys) > 1 {
		f.label("keys", fmt.Sprint(len(keys)))
	}
	return f
}

// jwkAlgo names a JWK's algorithm as Rewrap classifies it.
func jwkAlgo(k jwk) string {
	switch k.Kty {
	case "RSA":
		if n, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "=")); err == nil && len(n) > 0 {
			return fmt.Sprintf("RSA-%d", new(big.Int).SetBytes(n).BitLen())
		}
		return "RSA"
	case "EC":
		if k.Crv == "" {
			return "ECDSA"
		}
		return "ECDSA-" + k.Crv
	case "OKP":
		switch k.Crv {
		case "Ed25519", "Ed448", "X25519", "X448":
			return k.Crv
		}
	case "AKP": // post-quantum keys (ML-DSA) in JOSE
		if k.Alg != "" {
			return k.Alg
		}
	}
	return ""
}
