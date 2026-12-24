package srcan

import (
	"fmt"
	"sort"
	"strings"
)

// Hit is one place where code creates or uses a cryptographic algorithm.
type Hit struct {
	Line  int
	Names []string // algorithm names as Rewrap classifies them: RSA-1024, ECDSA-P256, AES-ECB
	Match string   // the call as written
}

// Analyze inventories the algorithms a Go, Python, Java or JavaScript
// file uses.
func Analyze(lang, src string) []Hit {
	f := Parse(lang, src)
	var hits []Hit
	switch lang {
	case "go":
		hits = f.goHits()
	case "python":
		hits = f.pyHits()
	case "java":
		hits = f.javaHits()
	case "js":
		hits = f.jsHits()
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Line < hits[j].Line })
	return hits
}

func hit(c Call, names ...string) Hit {
	return Hit{Line: c.Line, Names: names, Match: c.Name + "(…)"}
}

// suffix reports whether a resolved call name ends with one of the
// suffixes at a name boundary.
func suffix(name string, sfx ...string) bool {
	for _, s := range sfx {
		if name == s || strings.HasSuffix(name, "."+s) || strings.HasSuffix(name, "/"+s) {
			return true
		}
	}
	return false
}

func sized(base string, bits int64, ok bool) string {
	if !ok || bits <= 0 {
		return base
	}
	return fmt.Sprintf("%s-%d", base, bits)
}

// curveName normalizes curve spellings to Rewrap's: P256, P384, P521...
func curveName(s string) string {
	u := strings.ToUpper(strings.NewReplacer("-", "", "_", "").Replace(s))
	switch u {
	case "P256", "SECP256R1", "PRIME256V1", "NISTP256":
		return "P256"
	case "P384", "SECP384R1", "NISTP384":
		return "P384"
	case "P521", "SECP521R1", "NISTP521":
		return "P521"
	case "P224", "SECP224R1", "NISTP224":
		return "P224"
	case "P192", "SECP192R1", "PRIME192V1":
		return "P192"
	case "SECP256K1":
		return "secp256k1"
	}
	return ""
}

// ---------------------------------------------------------------- Go

// goCryptoPkg maps the packages that implement the standard library's
// cryptography (crypto/internal/fips140/rsa and the like, which the
// standard library and its tests call) and golang.org/x/crypto's copies to
// the public package whose rules apply.
func goCryptoPkg(p string) string {
	for _, pre := range []string{"crypto/internal/fips140/", "crypto/internal/", "golang.org/x/crypto/"} {
		if rest, ok := strings.CutPrefix(p, pre); ok {
			switch rest {
			case "rsa", "ecdsa", "ecdh", "ed25519", "mlkem", "mldsa", "dsa":
				return "crypto/" + rest
			}
		}
	}
	return p
}

// goSplit splits a resolved name into its import path and the rest:
// golang.org/x/crypto/ed25519.Sign is golang.org/x/crypto/ed25519 and Sign.
func goSplit(n string) (pkg, fn string) {
	slash := strings.LastIndex(n, "/") + 1
	dot := strings.Index(n[slash:], ".")
	if dot < 0 {
		return n, ""
	}
	return n[:slash+dot], n[slash+dot+1:]
}

// GenericKeyPair names a key pair whose algorithm is chosen at run time: it
// is reported, so the place is known, without claiming an algorithm.
const GenericKeyPair = "key pair (algorithm set at run time)"

// GenericSignature names a signature that can only be classical: Node's
// createSign and Signature with a digest name work with RSA, ECDSA and DSA
// keys.
const GenericSignature = "RSA, ECDSA or DSA signature"

func (f *File) goHits() []Hit {
	var out []Hit
	var outer []Call // calls whose arguments were read: inner curve calls belong to them
	inOuter := func(c Call) bool {
		for _, o := range outer {
			if o.Inside(c) {
				return true
			}
		}
		return false
	}
	for _, c := range f.Calls {
		pkg, fn := goSplit(c.Full)
		pkg = goCryptoPkg(pkg)
		switch pkg {
		case "crypto/rsa":
			switch fn {
			case "GenerateKey":
				bits, ok := f.Int(c.Arg(1, ""))
				out = append(out, hit(c, sized("RSA", bits, ok)))
				outer = append(outer, c)
			case "GenerateMultiPrimeKey":
				bits, ok := f.Int(c.Arg(2, ""))
				out = append(out, hit(c, sized("RSA", bits, ok)))
			case "EncryptPKCS1v15", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey", "SignPKCS1v15", "VerifyPKCS1v15":
				out = append(out, hit(c, "RSA"))
			case "EncryptOAEP", "DecryptOAEP":
				out = append(out, hit(c, "RSA-OAEP"))
			case "SignPSS", "VerifyPSS":
				out = append(out, hit(c, "RSA-PSS"))
			}
		case "crypto/ecdsa":
			switch fn {
			case "GenerateKey":
				name := "ECDSA"
				for _, d := range f.Calls {
					if c.Inside(d) && strings.HasPrefix(d.Full, "crypto/elliptic.") {
						if cv := curveName(strings.TrimPrefix(d.Full, "crypto/elliptic.")); cv != "" {
							name = "ECDSA-" + cv
						}
					}
				}
				out = append(out, hit(c, name))
				outer = append(outer, c)
			case "Sign", "SignASN1", "Verify", "VerifyASN1":
				out = append(out, hit(c, "ECDSA"))
			}
		case "crypto/elliptic":
			if cv := curveName(fn); cv != "" && !inOuter(c) {
				out = append(out, hit(c, "ECDSA-"+cv))
			}
		case "crypto/ecdh":
			switch fn {
			case "X25519":
				out = append(out, hit(c, "X25519"))
			case "P256", "P384", "P521":
				out = append(out, hit(c, "ECDH-"+fn))
			}
		case "crypto/ed25519":
			switch fn {
			case "GenerateKey", "Sign", "Verify", "NewKeyFromSeed":
				out = append(out, hit(c, "Ed25519"))
			}
		case "crypto/dsa":
			out = append(out, hit(c, "DSA"))
		case "crypto/des":
			if fn == "NewTripleDESCipher" {
				out = append(out, hit(c, "3DES"))
			} else if fn == "NewCipher" {
				out = append(out, hit(c, "DES-CBC"))
			}
		case "crypto/rc4":
			if fn == "NewCipher" {
				out = append(out, hit(c, "RC4"))
			}
		case "crypto/md5":
			if fn == "New" || fn == "Sum" {
				out = append(out, hit(c, "MD5"))
			}
		case "crypto/sha1":
			if fn == "New" || fn == "Sum" {
				out = append(out, hit(c, "SHA-1"))
			}
		case "crypto/cipher":
			switch fn {
			case "NewCBCEncrypter", "NewCBCDecrypter":
				out = append(out, hit(c, "AES-CBC"))
			}
		case "crypto/mldsa": // Go 1.27 and later
			switch fn {
			case "MLDSA44", "MLDSA65", "MLDSA87":
				out = append(out, hit(c, "ML-DSA-"+fn[5:]))
			}
		case "crypto/mlkem":
			switch {
			case strings.HasSuffix(fn, "1024"):
				out = append(out, hit(c, "ML-KEM-1024"))
			case strings.HasSuffix(fn, "768"):
				out = append(out, hit(c, "ML-KEM-768"))
			}
		case "crypto/x509":
			switch fn {
			case "ParsePKCS1PrivateKey", "ParsePKCS1PublicKey", "MarshalPKCS1PrivateKey", "MarshalPKCS1PublicKey":
				out = append(out, hit(c, "RSA"))
			case "ParseECPrivateKey", "MarshalECPrivateKey":
				out = append(out, hit(c, "ECDSA"))
			}
		}
	}
	// References that are not calls: x509.SHA1WithRSA, tls.VersionTLS10.
	for i := 0; i+2 < len(f.Toks); i++ {
		if f.Toks[i].Kind != Ident || !f.is(i+1, ".") || f.tok(i+2).Kind != Ident || i > 0 && f.is(i-1, ".") {
			continue
		}
		pkg, _ := goSplit(f.Resolve(f.Toks[i].Text + "." + f.Toks[i+2].Text))
		pkg = goCryptoPkg(pkg)
		name := f.Toks[i+2].Text
		line := f.Toks[i].Line
		switch {
		case pkg == "crypto/x509" && (strings.HasPrefix(name, "SHA1With") || name == "DSAWithSHA1" || name == "ECDSAWithSHA1"):
			out = append(out, Hit{Line: line, Names: []string{"SHA-1"}, Match: "x509." + name})
		case pkg == "crypto/x509" && strings.HasPrefix(name, "MD5With"):
			out = append(out, Hit{Line: line, Names: []string{"MD5"}, Match: "x509." + name})
		case pkg == "crypto/tls" && (name == "VersionSSL30" || name == "VersionTLS10" || name == "VersionTLS11"):
			out = append(out, Hit{Line: line, Names: []string{map[string]string{"VersionSSL30": "SSL 3.0", "VersionTLS10": "TLS 1.0", "VersionTLS11": "TLS 1.1"}[name]}, Match: "tls." + name})
		}
	}
	return out
}

// ---------------------------------------------------------------- Python

var pyCurves = map[string]string{"SECP192R1": "P192", "SECP224R1": "P224", "SECP256R1": "P256", "SECP384R1": "P384", "SECP521R1": "P521", "SECP256K1": "secp256k1",
	"BrainpoolP256R1": "brainpoolP256r1", "BrainpoolP384R1": "brainpoolP384r1", "BrainpoolP512R1": "brainpoolP512r1"}

func (f *File) pyHits() []Hit {
	var out []Hit
	var outer []Call
	inOuter := func(c Call) bool {
		for _, o := range outer {
			if o.Inside(c) {
				return true
			}
		}
		return false
	}
	pycrypto := func(n, mod string) bool {
		return strings.Contains(n, "Crypto."+mod) || strings.Contains(n, "Cryptodome."+mod) || strings.HasPrefix(n, mod)
	}
	for _, c := range f.Calls {
		n := c.Full
		switch {
		case suffix(n, "rsa.generate_private_key"):
			bits, ok := f.Int(c.Arg(1, "key_size"))
			out = append(out, hit(c, sized("RSA", bits, ok)))
		case suffix(n, "RSA.generate") && pycrypto(n, "PublicKey.RSA") || n == "rsa.newkeys":
			bits, ok := f.Int(c.Arg(0, "bits"))
			out = append(out, hit(c, sized("RSA", bits, ok)))
		case suffix(n, "dsa.generate_private_key"):
			bits, ok := f.Int(c.Arg(0, "key_size"))
			out = append(out, hit(c, sized("DSA", bits, ok)))
		case suffix(n, "DSA.generate") && pycrypto(n, "PublicKey.DSA"):
			bits, ok := f.Int(c.Arg(0, "bits"))
			out = append(out, hit(c, sized("DSA", bits, ok)))
		case suffix(n, "ec.generate_private_key"):
			name := "ECDSA"
			for _, d := range f.Calls {
				if c.Inside(d) {
					if cv, ok := pyCurves[d.Name[strings.LastIndex(d.Name, ".")+1:]]; ok {
						name = "ECDSA-" + cv
					}
				}
			}
			out = append(out, hit(c, name))
			outer = append(outer, c)
		case suffix(n, "ECC.generate") && pycrypto(n, "PublicKey.ECC"):
			name := "ECDSA"
			if s, ok := f.Str(c.Arg(-1, "curve")); ok {
				if cv := curveName(s); cv != "" {
					name = "ECDSA-" + cv
				}
			}
			out = append(out, hit(c, name))
		case suffix(n, "Ed25519PrivateKey.generate", "Ed448PrivateKey.generate", "X25519PrivateKey.generate", "X448PrivateKey.generate"):
			k := n[strings.LastIndex(n[:len(n)-len(".generate")], ".")+1 : len(n)-len("PrivateKey.generate")]
			out = append(out, hit(c, k))
		case suffix(n, "dh.generate_parameters"):
			bits, ok := f.Int(c.Arg(1, "key_size"))
			out = append(out, hit(c, sized("Diffie-Hellman", bits, ok)))
		case n == "hashlib.md5" || n == "hashlib.sha1":
			out = append(out, hit(c, map[string]string{"hashlib.md5": "MD5", "hashlib.sha1": "SHA-1"}[n]))
		case n == "hashlib.new":
			if s, ok := f.Str(c.Arg(0, "name")); ok {
				switch strings.ToLower(s) {
				case "md5":
					out = append(out, hit(c, "MD5"))
				case "sha1":
					out = append(out, hit(c, "SHA-1"))
				}
			}
		case suffix(n, "algorithms.TripleDES") || suffix(n, "DES3.new") && pycrypto(n, "Cipher.DES3"):
			out = append(out, hit(c, "3DES"))
		case suffix(n, "DES.new") && pycrypto(n, "Cipher.DES"):
			out = append(out, hit(c, "DES-CBC"))
		case suffix(n, "algorithms.ARC4") || suffix(n, "ARC4.new") && pycrypto(n, "Cipher.ARC4"):
			out = append(out, hit(c, "RC4"))
		case suffix(n, "modes.ECB"):
			out = append(out, hit(c, "AES-ECB"))
			outer = append(outer, c)
		case suffix(n, "AES.new") && pycrypto(n, "Cipher.AES"):
			if Has(c.Arg(1, "mode"), "MODE_ECB") {
				out = append(out, hit(c, "AES-ECB"))
			}
		case strings.HasPrefix(n, "paramiko.") && suffix(n, "RSAKey.generate", "DSSKey.generate", "ECDSAKey.generate"):
			// SSH keys made with paramiko.
			switch {
			case suffix(n, "RSAKey.generate"):
				bits, ok := f.Int(c.Arg(0, "bits"))
				out = append(out, hit(c, sized("RSA", bits, ok)))
			case suffix(n, "DSSKey.generate"):
				bits, ok := f.Int(c.Arg(0, "bits"))
				out = append(out, hit(c, sized("DSA", bits, ok)))
			default:
				out = append(out, hit(c, "ECDSA"))
			}
		case n == "nacl.public.PrivateKey.generate" || n == "nacl.public.Box" || n == "nacl.public.SealedBox":
			out = append(out, hit(c, "X25519")) // PyNaCl: Curve25519 boxes
		case n == "nacl.signing.SigningKey.generate" || n == "nacl.signing.SigningKey":
			out = append(out, hit(c, "Ed25519"))
		case n == "jwt.encode" || n == "jose.jwt.encode" || n == "jwt.JWT.encode":
			// PyJWT and python-jose: the JWS algorithm (HMAC by default).
			if a, ok := f.Str(c.Arg(2, "algorithm")); ok {
				if jn := joseAlg(a); jn != "" {
					out = append(out, hit(c, jn))
				}
			}
		case suffix(n, "KeyEncapsulation") && strings.Contains(n, "oqs"):
			if s, ok := f.Str(c.Arg(0, "")); ok && strings.Contains(strings.ToUpper(s), "ML-KEM") {
				out = append(out, hit(c, strings.ToUpper(s)))
			}
		}
		_ = inOuter
	}
	for i, t := range f.Toks {
		// Used (MLKEM768PrivateKey.generate()), not only imported.
		if n, ok := pyPQ[t.Text]; ok && t.Kind == Ident && i+1 < len(f.Toks) && f.Toks[i+1].Text == "." {
			out = append(out, Hit{Line: t.Line, Names: []string{n}, Match: t.Text})
		}
	}
	return out
}

// ---------------------------------------------------------------- Java

var javaKPG = map[string]string{"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA", "DH": "Diffie-Hellman", "DIFFIEHELLMAN": "Diffie-Hellman",
	"X25519": "X25519", "XDH": "X25519", "ED25519": "Ed25519", "EDDSA": "Ed25519", "ML-KEM": "ML-KEM-768", "ML-KEM-768": "ML-KEM-768", "ML-KEM-1024": "ML-KEM-1024",
	"ML-DSA": "ML-DSA-65", "ML-DSA-65": "ML-DSA-65", "ML-DSA-87": "ML-DSA-87"}

// JavaCipher maps a JCA transformation ("AES/ECB/PKCS5Padding") to names.
func JavaCipher(t string) []string {
	parts := strings.Split(strings.ToUpper(t), "/")
	alg := parts[0]
	mode := ""
	if len(parts) > 1 {
		mode = parts[1]
	}
	switch {
	case strings.HasPrefix(alg, "DESEDE"), alg == "TRIPLEDES":
		return []string{"3DES"}
	case alg == "DES":
		return []string{"DES-CBC"}
	case alg == "RC4", alg == "ARCFOUR":
		return []string{"RC4"}
	case alg == "RSA":
		return []string{"RSA"}
	case alg == "AES" && (mode == "" || mode == "ECB"):
		return []string{"AES-ECB"} // a bare "AES" transformation defaults to ECB
	case strings.HasPrefix(alg, "AES"):
		return []string{"AES-" + mode}
	case alg == "CHACHA20-POLY1305", alg == "CHACHA20":
		return []string{"ChaCha20-Poly1305"}
	}
	return []string{alg}
}

func javaSignature(s string) []string {
	u := strings.ToUpper(s)
	h, alg, ok := strings.Cut(u, "WITH")
	if !ok {
		return nil
	}
	var out []string
	switch {
	case strings.HasPrefix(alg, "RSA"):
		out = append(out, "RSA signature")
	case strings.HasPrefix(alg, "ECDSA"):
		out = append(out, "ECDSA")
	case strings.HasPrefix(alg, "DSA"):
		out = append(out, "DSA signature")
	default:
		return nil
	}
	if h == "SHA1" || h == "MD5" {
		out = append(out, map[string]string{"SHA1": "SHA-1", "MD5": "MD5"}[h])
	}
	return out
}

// javaConstName reads the algorithm a constant names, from its last
// segment: KeyType.EC, Algorithms.RSA, SignAlgorithm.SHA256withRSA.
func javaConstName(arg []Tok) string {
	if len(arg) == 0 || arg[len(arg)-1].Kind != Ident {
		return ""
	}
	for _, t := range arg {
		if t.Kind != Ident && !(t.Kind == Punct && t.Text == ".") {
			return ""
		}
	}
	return strings.ToUpper(arg[len(arg)-1].Text)
}

func (f *File) javaHits() []Hit {
	var out []Hit
	for _, c := range f.Calls {
		short := c.Name
		if i := strings.LastIndex(short, "."); i >= 0 {
			if j := strings.LastIndex(short[:i], "."); j >= 0 {
				short = short[j+1:] // javax.crypto.Cipher.getInstance -> Cipher.getInstance
			}
		}
		switch short {
		case "KeyPairGenerator.getInstance":
			s, ok := f.Str(c.Arg(0, ""))
			if !ok {
				// The algorithm comes from elsewhere: a constant such as
				// KeyType.EC names it; a parameter does not.
				if n := javaConstName(c.Arg(0, "")); n != "" {
					if base, known := javaKPG[n]; known {
						out = append(out, hit(c, base))
						continue
					}
				}
				out = append(out, hit(c, GenericKeyPair))
				continue
			}
			base, known := javaKPG[strings.ToUpper(s)]
			if !known {
				base = s
			}
			name := base
			// The generator's size: kpg.initialize(2048) or
			// initialize(new ECGenParameterSpec("secp256r1")).
			for v, vc := range f.Vars {
				if vc.start != c.start {
					continue
				}
				for _, ini := range f.CallsOn(v, "initialize") {
					if bits, ok := f.Int(ini.Arg(0, "")); ok && base != "ECDSA" {
						name = sized(base, bits, true)
					}
					for _, d := range f.Calls {
						if ini.Inside(d) && suffix(d.Name, "new ECGenParameterSpec", "ECGenParameterSpec") {
							if cs, ok := f.Str(d.Arg(0, "")); ok {
								if cv := curveName(cs); cv != "" {
									name = "ECDSA-" + cv
								}
							}
						}
					}
				}
			}
			out = append(out, hit(c, name))
		case "KeyPairGenerator.generateKeyPair", "KeyPairGenerator.genKeyPair":
			// handled with getInstance
		case "SecureUtil.generateKeyPair", "KeyUtil.generateKeyPair": // Hutool
			if str, ok := f.Str(c.Arg(0, "")); ok {
				if base, known := javaKPG[strings.ToUpper(str)]; known {
					out = append(out, hit(c, base))
				}
			}
		case "SecureUtil.rsa", "new RSA", "new AsymmetricCrypto": // Hutool's RSA
			if strings.Contains(f.Resolve(strings.TrimPrefix(c.Name, "new ")), "hutool") || strings.HasPrefix(short, "SecureUtil") {
				out = append(out, hit(c, "RSA"))
			}
		case "SecureUtil.sign", "new Sign", "SecureUtil.sm2", "new SM2": // Hutool's signatures and SM2
			if strings.HasSuffix(short, "sm2") || strings.HasSuffix(short, "SM2") {
				out = append(out, hit(c, "SM2"))
			} else if n := javaConstName(c.Arg(0, "")); n != "" {
				if names := javaSignature(n); names != nil {
					out = append(out, hit(c, names...))
				}
			}
		case "new RSAKeyPairGenerator", "new RSAEngine", "new RSADigestSigner", "new PSSSigner": // Bouncy Castle
			out = append(out, hit(c, "RSA"))
		case "new ECKeyPairGenerator", "new ECDSASigner", "new ECDHBasicAgreement", "new ECDHCBasicAgreement":
			out = append(out, hit(c, "ECDSA"))
		case "new Ed25519KeyPairGenerator", "new Ed25519Signer":
			out = append(out, hit(c, "Ed25519"))
		case "new DSAKeyPairGenerator", "new DSASigner":
			out = append(out, hit(c, "DSA"))
		case "new X25519KeyPairGenerator", "new X25519Agreement":
			out = append(out, hit(c, "X25519"))
		case "new MLKEMKeyPairGenerator", "new MLKEMGenerator", "new MLKEMExtractor": // Bouncy Castle 1.79
			out = append(out, hit(c, bcParam(f, "ML-KEM", "ml_kem_", "768")))
		case "new MLDSAKeyPairGenerator", "new MLDSASigner":
			out = append(out, hit(c, bcParam(f, "ML-DSA", "ml_dsa_", "65")))
		case "Cipher.getInstance":
			if s, ok := f.Str(c.Arg(0, "")); ok {
				out = append(out, hit(c, JavaCipher(s)...))
			}
		case "KeyGenerator.getInstance":
			if s, ok := f.Str(c.Arg(0, "")); ok {
				switch u := strings.ToUpper(s); {
				case strings.HasPrefix(u, "DESEDE"):
					out = append(out, hit(c, "3DES"))
				case u == "DES":
					out = append(out, hit(c, "DES-CBC"))
				case u == "RC4" || u == "ARCFOUR":
					out = append(out, hit(c, "RC4"))
				}
			}
		case "MessageDigest.getInstance":
			if s, ok := f.Str(c.Arg(0, "")); ok {
				switch strings.ToUpper(strings.ReplaceAll(s, "-", "")) {
				case "MD5":
					out = append(out, hit(c, "MD5"))
				case "SHA1", "SHA":
					out = append(out, hit(c, "SHA-1"))
				}
			}
		case "Signature.getInstance":
			if s, ok := f.Str(c.Arg(0, "")); ok {
				if names := javaSignature(s); names != nil {
					out = append(out, hit(c, names...))
				}
			}
		case "KeyAgreement.getInstance":
			if s, ok := f.Str(c.Arg(0, "")); ok {
				if n, ok := map[string]string{"ECDH": "ECDH", "DH": "Diffie-Hellman", "DIFFIEHELLMAN": "Diffie-Hellman", "X25519": "X25519", "XDH": "X25519"}[strings.ToUpper(s)]; ok {
					out = append(out, hit(c, n))
				}
			}
		}
	}
	// Key generation through a project's own wrapper (CertGenUtils.generateKeyPair(2048),
	// keyGen.generateKeyPair() on a generator made in another file): the
	// place is reported without an algorithm, unless a line already has a
	// precise finding.
	lines := map[int]bool{}
	for _, h := range out {
		lines[h.Line] = true
	}
	for _, c := range f.Calls {
		if lines[c.Line] || strings.HasPrefix(c.Name, "new ") {
			continue
		}
		recv, name := "", c.Name
		if i := strings.LastIndex(c.Name, "."); i >= 0 {
			recv, name = c.Name[:i], c.Name[i+1:]
		}
		if vc, ok := f.Vars[recv]; ok && (strings.HasSuffix(vc.Name, "KeyPairGenerator.getInstance") ||
			strings.HasPrefix(vc.Name, "new ") && strings.HasSuffix(vc.Name, "KeyPairGenerator")) {
			continue // reported where it was made, with the algorithm
		}
		if name == "generateKeyPair" || name == "genKeyPair" {
			out = append(out, hit(c, GenericKeyPair))
			lines[c.Line] = true
		}
	}
	return out
}

// ---------------------------------------------------------------- JavaScript

// NodeCipher maps OpenSSL-style names ("aes-128-ecb", "des-ede3-cbc").
func NodeCipher(s string) []string {
	n := strings.ToLower(s)
	switch {
	case strings.HasPrefix(n, "des-ede3"), strings.HasPrefix(n, "des3"):
		return []string{"3DES"}
	case strings.HasPrefix(n, "des"):
		return []string{"DES-CBC"}
	case strings.HasPrefix(n, "rc4"):
		return []string{"RC4"}
	case strings.HasPrefix(n, "aes"):
		return []string{strings.ToUpper(n)}
	case strings.HasPrefix(n, "chacha20"):
		return []string{"ChaCha20-Poly1305"}
	}
	return []string{n}
}

var jsKeyTypes = map[string]string{"rsa": "RSA", "rsa-pss": "RSA-PSS", "ec": "ECDSA", "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448", "dsa": "DSA", "dh": "Diffie-Hellman",
	// Node.js 24.7 and later.
	"ml-kem-512": "ML-KEM-512", "ml-kem-768": "ML-KEM-768", "ml-kem-1024": "ML-KEM-1024", "ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87"}

var webCrypto = map[string]string{"RSA-OAEP": "RSA", "RSASSA-PKCS1-V1_5": "RSA", "RSA-PSS": "RSA", "ECDSA": "ECDSA", "ECDH": "ECDH", "ED25519": "Ed25519", "X25519": "X25519"}

// joseAlg maps a JWS or JWE algorithm name (jose's generateKeyPair("ES256")).
func joseAlg(a string) string {
	u := strings.ToUpper(a)
	switch {
	case u == "ES256":
		return "ECDSA-P256"
	case u == "ES384":
		return "ECDSA-P384"
	case u == "ES512":
		return "ECDSA-P521"
	case u == "ES256K":
		return "ECDSA-secp256k1"
	case strings.HasPrefix(u, "RS"), strings.HasPrefix(u, "PS"):
		return "RSA signature"
	case strings.HasPrefix(u, "RSA-OAEP"), u == "RSA1_5":
		return "RSA-OAEP"
	case u == "EDDSA", u == "ED25519":
		return "Ed25519"
	case strings.HasPrefix(u, "ECDH-ES"):
		return "ECDH"
	}
	return ""
}

func (f *File) jsHits() []Hit {
	var out []Hit
	crypto := func(n string) bool {
		return strings.HasPrefix(n, "crypto.") || !strings.Contains(n, ".")
	}
	used := map[int]bool{} // object literals already read as a call's options
	for _, c := range f.Calls {
		n := c.Full
		fn := n[strings.LastIndex(n, ".")+1:]
		switch {
		case n == "node-forge.pki.rsa.generateKeyPair" || n == "node-forge.rsa.generateKeyPair" || strings.HasSuffix(n, "pki.rsa.generateKeyPair") && strings.Contains(n, "forge"):
			// node-forge: generateKeyPair(bits) or generateKeyPair({bits}).
			bits, ok := f.Int(c.Arg(0, ""))
			if !ok {
				bits, ok = f.Int(f.Props(c.Arg(0, ""))["bits"])
			}
			out = append(out, hit(c, sized("RSA", bits, ok)))
		case (fn == "sign") && (n == "jsonwebtoken.sign" || strings.HasPrefix(n, "jsonwebtoken.")):
			// jsonwebtoken: the algorithm option (HMAC by default).
			if a, ok := f.Str(f.Props(c.Arg(2, ""))["algorithm"]); ok {
				if jn := joseAlg(a); jn != "" {
					out = append(out, hit(c, jn))
				}
			}
		case fn == "generateKeyPair" && strings.HasPrefix(n, "jose."):
			if t, ok := f.Str(c.Arg(0, "")); ok {
				if jn := joseAlg(t); jn != "" {
					out = append(out, hit(c, jn))
				}
			}
		case fn == "generateKeyPair" && (strings.HasSuffix(n, "Curve.generateKeyPair") || strings.Contains(n, "libsignal") || strings.Contains(n, "curve25519")):
			out = append(out, hit(c, "X25519")) // Signal protocol libraries: Curve25519
		case (fn == "generateKeyPair" || fn == "generateKeyPairSync") && crypto(n):
			t, ok := f.Str(c.Arg(0, ""))
			if !ok {
				if len(c.Arg(0, "")) > 0 {
					out = append(out, hit(c, GenericKeyPair))
				}
				continue
			}
			name, known := jsKeyTypes[strings.ToLower(t)]
			if !known {
				// jose and other JOSE libraries name a JWS or JWE algorithm.
				if jn := joseAlg(t); jn != "" {
					out = append(out, hit(c, jn))
				}
				continue
			}
			if opts := c.Arg(1, ""); len(opts) > 0 {
				p := f.Props(opts)
				if bits, ok := f.Int(p["modulusLength"]); ok && strings.HasPrefix(name, "RSA") || ok && name == "DSA" {
					name = sized(strings.TrimSuffix(name, "-PSS"), bits, true)
				}
				if cs, ok := f.Str(p["namedCurve"]); ok && name == "ECDSA" {
					if cv := curveName(cs); cv != "" {
						name = "ECDSA-" + cv
					}
				}
				used[c.start] = true
			}
			out = append(out, hit(c, name))
		case (fn == "createCipheriv" || fn == "createDecipheriv" || fn == "createCipher" || fn == "createDecipher") && crypto(n):
			if s, ok := f.Str(c.Arg(0, "")); ok {
				out = append(out, hit(c, NodeCipher(s)...))
			}
		case fn == "createHash" && crypto(n):
			if s, ok := f.Str(c.Arg(0, "")); ok {
				switch strings.ToLower(s) {
				case "md5":
					out = append(out, hit(c, "MD5"))
				case "sha1":
					out = append(out, hit(c, "SHA-1"))
				}
			}
		case fn == "createECDH" && crypto(n):
			name := "ECDH"
			if s, ok := f.Str(c.Arg(0, "")); ok {
				if cv := curveName(s); cv != "" {
					name = "ECDH-" + cv
				}
			}
			out = append(out, hit(c, name))
		case (fn == "publicEncrypt" || fn == "privateDecrypt" || fn == "privateEncrypt" || fn == "publicDecrypt") && crypto(n):
			out = append(out, hit(c, "RSA")) // Node's RSA-only operations
		case (fn == "createSign" || fn == "createVerify") && crypto(n):
			name := GenericSignature
			if s, ok := f.Str(c.Arg(0, "")); ok {
				u := strings.ToUpper(s)
				switch {
				case strings.HasPrefix(u, "RSA-"):
					name = "RSA signature"
				case strings.HasPrefix(u, "DSA"):
					name = "DSA signature"
				case strings.HasPrefix(u, "ECDSA"):
					name = "ECDSA"
				}
			}
			out = append(out, hit(c, name))
		case (n == "crypto.sign" || n == "crypto.verify") && len(c.Args) >= 3:
			// With a digest name it can only be RSA, ECDSA or DSA. With
			// null the key decides (Ed25519, ML-DSA, or a classical one).
			if a := c.Arg(0, ""); len(a) == 1 && (a[0].Text == "null" || a[0].Text == "undefined") {
				out = append(out, hit(c, keyDecides))
			} else {
				out = append(out, hit(c, GenericSignature))
			}
		case (fn == "createDiffieHellman" || fn == "getDiffieHellman") && crypto(n):
			out = append(out, hit(c, "Diffie-Hellman"))
		}
	}
	// WebCrypto algorithm objects, wherever they are written:
	// { name: 'RSA-OAEP', modulusLength: 2048 }, { name: 'ECDSA', namedCurve: 'P-256' }.
	for i, t := range f.Toks {
		if t.Kind != Punct || t.Text != "{" {
			continue
		}
		end := f.match(i)
		if end >= len(f.Toks) {
			continue
		}
		p := f.Props(f.Toks[i : end+1])
		nm, ok := f.Str(p["name"])
		if !ok {
			continue
		}
		base, known := webCrypto[strings.ToUpper(nm)]
		if !known {
			continue
		}
		name := base
		if bits, ok := f.Int(p["modulusLength"]); ok && base == "RSA" {
			name = sized("RSA", bits, true)
		} else if base == "RSA" {
			name = map[string]string{"RSA-OAEP": "RSA-OAEP", "RSASSA-PKCS1-V1_5": "RSA signature", "RSA-PSS": "RSA-PSS"}[strings.ToUpper(nm)]
		}
		if cs, ok := f.Str(p["namedCurve"]); ok && (base == "ECDSA" || base == "ECDH") {
			if cv := curveName(cs); cv != "" {
				name = base + "-" + cv
			}
		}
		out = append(out, Hit{Line: t.Line, Names: []string{name}, Match: "{ name: '" + nm + "' }"})
	}
	for _, t := range f.Toks {
		if t.Kind == Ident && (t.Text == "ml_kem768" || t.Text == "ml_kem1024") {
			out = append(out, Hit{Line: t.Line, Names: []string{map[string]string{"ml_kem768": "ML-KEM-768", "ml_kem1024": "ML-KEM-1024"}[t.Text]}, Match: t.Text})
			break
		}
	}
	_ = used
	// crypto.sign(null, …): when the file makes its own keys, those keys
	// name the algorithm and are reported; otherwise the signature is
	// reported as possibly classical.
	ownKeys := false
	for _, h := range out {
		for _, nm := range h.Names {
			for _, v := range jsKeyTypes {
				ownKeys = ownKeys || nm == v
			}
		}
	}
	kept := out[:0]
	for _, h := range out {
		if len(h.Names) == 1 && h.Names[0] == keyDecides {
			if ownKeys {
				continue
			}
			h.Names = []string{GenericSignature}
		}
		kept = append(kept, h)
	}
	return kept
}

// keyDecides marks crypto.sign(null, …) until the file's keys are known.
const keyDecides = "\x00signature by key type"

// pyPQ are cryptography's post-quantum key classes (47 and later).
var pyPQ = map[string]string{"MLKEM768PrivateKey": "ML-KEM-768", "MLKEM1024PrivateKey": "ML-KEM-1024",
	"MLDSA44PrivateKey": "ML-DSA-44", "MLDSA65PrivateKey": "ML-DSA-65", "MLDSA87PrivateKey": "ML-DSA-87"}

// bcParam reads a Bouncy Castle parameter set (MLKEMParameters.ml_kem_1024)
// from the file, defaulting to the common size.
func bcParam(f *File, name, field, def string) string {
	for _, t := range f.Toks {
		if t.Kind == Ident && strings.HasPrefix(t.Text, field) {
			return name + "-" + strings.TrimPrefix(t.Text, field)
		}
	}
	return name + "-" + def
}
