package scan

import (
	"fmt"

	"github.com/miteshpant/rewrap/pkg/algo"
	"path/filepath"
	"regexp"
	"strings"
)

// FormatCode is reported for source files that call cryptographic APIs.
const FormatCode = "Source code"

type codeRule struct {
	re *regexp.Regexp
	// algo returns the algorithm for a match (submatches available).
	algo func(m []string) []string
}

func fixed(names ...string) func([]string) []string { return func([]string) []string { return names } }

func rule(pattern string, f func([]string) []string) codeRule {
	return codeRule{regexp.MustCompile(pattern), f}
}

var javaKPG = map[string]string{"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA", "DH": "Diffie-Hellman", "DIFFIEHELLMAN": "Diffie-Hellman",
	"X25519": "X25519", "XDH": "X25519", "ED25519": "Ed25519", "EDDSA": "Ed25519", "ML-KEM": "ML-KEM-768", "ML-DSA": "ML-DSA-65"}

// javaCipher maps a JCA transformation ("AES/ECB/PKCS5Padding") to names.
func javaCipher(m []string) []string {
	parts := strings.Split(strings.ToUpper(m[1]), "/")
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

// nodeCipher maps OpenSSL-style names ("aes-128-ecb", "des-ede3-cbc").
func nodeCipher(m []string) []string {
	n := strings.ToLower(m[1])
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

func javaSignature(m []string) []string {
	out := []string{strings.ToUpper(m[2]) + " signature"}
	if strings.EqualFold(m[2], "ECDSA") {
		out[0] = "ECDSA"
	}
	if h := strings.ToUpper(m[1]); h == "SHA1" || h == "MD5" {
		out = append(out, map[string]string{"SHA1": "SHA-1", "MD5": "MD5"}[h])
	}
	return out
}

var codeRules = map[string][]codeRule{
	"go": {
		rule(`\brsa\.GenerateKey\(`, fixed("RSA")),
		rule(`\becdsa\.GenerateKey\(`, fixed("ECDSA")),
		rule(`\bed25519\.GenerateKey\(`, fixed("Ed25519")),
		rule(`\becdh\.(X25519|P256|P384|P521)\(\)`, func(m []string) []string {
			if m[1] == "X25519" {
				return []string{"X25519"}
			}
			return []string{"ECDH-" + m[1]}
		}),
		rule(`\bdes\.NewTripleDESCipher\(`, fixed("3DES")),
		rule(`\bdes\.NewCipher\(`, fixed("DES-CBC")),
		rule(`\brc4\.NewCipher\(`, fixed("RC4")),
		rule(`\bmd5\.(New|Sum)\(`, fixed("MD5")),
		rule(`\bsha1\.(New|Sum)\(`, fixed("SHA-1")),
		rule(`\bcipher\.NewCBC(En|De)crypter\(`, fixed("AES-CBC")),
		rule(`\bx509\.(SHA1|MD5)With`, func(m []string) []string { return []string{map[string]string{"SHA1": "SHA-1", "MD5": "MD5"}[m[1]]} }),
		rule(`\bmlkem\.(GenerateKey768|NewDecapsulationKey768|NewEncapsulationKey768)\(`, fixed("ML-KEM-768")),
		rule(`\bmlkem\.(GenerateKey1024|NewDecapsulationKey1024|NewEncapsulationKey1024)\(`, fixed("ML-KEM-1024")),
		// Using keys, not only generating them.
		rule(`\brsa\.(EncryptPKCS1v15|DecryptPKCS1v15|DecryptPKCS1v15SessionKey|SignPKCS1v15|VerifyPKCS1v15)\(`, fixed("RSA")),
		rule(`\brsa\.(EncryptOAEP|DecryptOAEP)\(`, fixed("RSA-OAEP")),
		rule(`\brsa\.(SignPSS|VerifyPSS)\(`, fixed("RSA-PSS")),
		rule(`\becdsa\.(Sign|SignASN1|Verify|VerifyASN1)\(`, fixed("ECDSA")),
		rule(`\belliptic\.(P224|P256|P384|P521)\(\)`, fixed("ECDSA")),
		rule(`\bed25519\.(Sign|Verify|NewKeyFromSeed)\(`, fixed("Ed25519")),
		rule(`\bx509\.(ParsePKCS1PrivateKey|ParsePKCS1PublicKey|MarshalPKCS1PrivateKey|MarshalPKCS1PublicKey)\(`, fixed("RSA")),
		rule(`\bx509\.(ParseECPrivateKey|MarshalECPrivateKey)\(`, fixed("ECDSA")),
		rule(`\bdsa\.(GenerateParameters|GenerateKey|Sign|Verify)\(`, fixed("DSA")),
		rule(`\btls\.Version(SSL30|TLS10|TLS11)\b`, func(m []string) []string {
			return []string{map[string]string{"SSL30": "SSL 3.0", "TLS10": "TLS 1.0", "TLS11": "TLS 1.1"}[m[1]]}
		}),
	},
	"python": {
		rule(`\brsa\.generate_private_key\(`, fixed("RSA")),
		rule(`\bRSA\.generate\(`, fixed("RSA")),
		rule(`\bec\.generate_private_key\(`, fixed("ECDSA")),
		rule(`\b(Ed25519|X25519)PrivateKey\.generate\(`, func(m []string) []string { return []string{m[1]} }),
		rule(`\bhashlib\.(md5|sha1)\(`, func(m []string) []string { return []string{map[string]string{"md5": "MD5", "sha1": "SHA-1"}[m[1]]} }),
		rule(`\balgorithms\.TripleDES\(|\bDES3\.new\(`, fixed("3DES")),
		rule(`\bDES\.new\(`, fixed("DES-CBC")),
		rule(`\balgorithms\.ARC4\(|\bARC4\.new\(`, fixed("RC4")),
		rule(`\bmodes\.ECB\(|\bMODE_ECB\b`, fixed("AES-ECB")),
		rule(`\bMLKEM768PrivateKey\b`, fixed("ML-KEM-768")),
	},
	"java": {
		rule(`KeyPairGenerator\.getInstance\(\s*"([\w-]+)"`, func(m []string) []string {
			if n, ok := javaKPG[strings.ToUpper(m[1])]; ok {
				return []string{n}
			}
			return []string{m[1]}
		}),
		rule(`Cipher\.getInstance\(\s*"([^"]+)"`, javaCipher),
		rule(`MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)"`, func(m []string) []string {
			if m[1] == "MD5" {
				return []string{"MD5"}
			}
			return []string{"SHA-1"}
		}),
		rule(`Signature\.getInstance\(\s*"(\w+?)with(RSA|ECDSA|DSA)`, javaSignature),
		rule(`KeyAgreement\.getInstance\(\s*"(ECDH|DH|X25519|XDH)"`, func(m []string) []string {
			return []string{map[string]string{"ECDH": "ECDH", "DH": "Diffie-Hellman", "X25519": "X25519", "XDH": "X25519"}[m[1]]}
		}),
	},
	"js": {
		rule(`generateKeyPair(?:Sync)?\(\s*['"](rsa|rsa-pss|ec|ed25519|x25519|dsa|dh)['"]`, func(m []string) []string {
			return []string{map[string]string{"rsa": "RSA", "rsa-pss": "RSA-PSS", "ec": "ECDSA", "ed25519": "Ed25519", "x25519": "X25519", "dsa": "DSA", "dh": "Diffie-Hellman"}[m[1]]}
		}),
		rule(`createCipheriv\(\s*['"]([\w-]+)['"]`, nodeCipher),
		rule(`createHash\(\s*['"](md5|sha1)['"]`, func(m []string) []string { return []string{map[string]string{"md5": "MD5", "sha1": "SHA-1"}[m[1]]} }),
		rule(`name:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH)['"]`, func(m []string) []string {
			return []string{map[string]string{"RSA-OAEP": "RSA-OAEP", "RSASSA-PKCS1-v1_5": "RSA signature", "RSA-PSS": "RSA-PSS", "ECDSA": "ECDSA", "ECDH": "ECDH"}[m[1]]}
		}),
		rule(`\bml_kem768\b`, fixed("ML-KEM-768")),
	},
	"c": {
		rule(`\bRSA_generate_key(?:_ex)?\(|\bEVP_PKEY_RSA\b`, fixed("RSA")),
		rule(`\bEC_KEY_new_by_curve_name\(|\bEVP_PKEY_EC\b`, fixed("ECDSA")),
		// OpenSSL 3 key generation by name.
		rule(`\bEVP_RSA_gen\(|\bEVP_PKEY_(?:Q_keygen|CTX_new_from_name)\([^;]*?"RSA(?:-PSS)?"`, fixed("RSA")),
		rule(`\bEVP_EC_gen\(|\bEVP_PKEY_(?:Q_keygen|CTX_new_from_name)\([^;]*?"EC"`, fixed("ECDSA")),
		rule(`\bEVP_des_ede3?_\w+\(`, fixed("3DES")),
		rule(`\bEVP_rc4\(`, fixed("RC4")),
		rule(`\bEVP_aes_\d+_ecb\(`, fixed("AES-ECB")),
		rule(`\bMD5\(|\bEVP_md5\(`, fixed("MD5")),
		rule(`\bSHA1\(|\bEVP_sha1\(`, fixed("SHA-1")),
	},
	"cs": {
		rule(`\bRSA\.Create\(|\bRSACryptoServiceProvider\b`, fixed("RSA")),
		rule(`\bECDsa\.Create\(`, fixed("ECDSA")),
		rule(`\bECDiffieHellman\.Create\(`, fixed("ECDH")),
		rule(`\bTripleDES\.Create\(|\bTripleDESCryptoServiceProvider\b`, fixed("3DES")),
		rule(`\bDES\.Create\(|\bDESCryptoServiceProvider\b`, fixed("DES-CBC")),
		rule(`\bMD5\.Create\(|\bMD5CryptoServiceProvider\b`, fixed("MD5")),
		rule(`\bSHA1\.Create\(|\bSHA1Managed\b`, fixed("SHA-1")),
		rule(`\bCipherMode\.ECB\b`, fixed("AES-ECB")),
	},
	"php": {
		rule(`\bopenssl_pkey_new\(|\bOPENSSL_KEYTYPE_RSA\b`, fixed("RSA")),
		rule(`\bOPENSSL_KEYTYPE_EC\b`, fixed("ECDSA")),
		rule(`\bOPENSSL_KEYTYPE_DSA\b`, fixed("DSA")),
		rule(`\bopenssl_(?:encrypt|decrypt)\(\s*[^,]+,\s*['"]([\w-]+)['"]`, nodeCipher),
		rule(`\bopenssl_(?:public_encrypt|private_decrypt|private_encrypt|public_decrypt)\(`, fixed("RSA")),
		rule(`\bsodium_crypto_box(?:_keypair|_seal)?\(|\bsodium_crypto_kx_keypair\(`, fixed("X25519")),
		rule(`\bsodium_crypto_sign(?:_keypair|_detached)?\(`, fixed("Ed25519")),
		rule(`(?:^|[^\w>$:])(md5|sha1)\(`, func(m []string) []string { return []string{map[string]string{"md5": "MD5", "sha1": "SHA-1"}[m[1]]} }),
	},
	"ruby": {
		rule(`OpenSSL::PKey::RSA\.(?:new|generate)\b`, fixed("RSA")),
		rule(`OpenSSL::PKey::EC\.(?:new|generate)\b`, fixed("ECDSA")),
		rule(`OpenSSL::PKey::DSA\.(?:new|generate)\b`, fixed("DSA")),
		rule(`OpenSSL::Cipher\.new\(\s*['"]([\w-]+)['"]`, nodeCipher),
		rule(`\bDigest::(MD5|SHA1)\b|OpenSSL::Digest::(MD5|SHA1)\b`, func(m []string) []string {
			if m[1] == "MD5" || m[2] == "MD5" {
				return []string{"MD5"}
			}
			return []string{"SHA-1"}
		}),
		rule(`\bRbNaCl::(?:PrivateKey|Box)\b`, fixed("X25519")),
		rule(`\bRbNaCl::SigningKey\b|\bEd25519::SigningKey\b`, fixed("Ed25519")),
	},
	"swift": {
		rule(`\bkSecAttrKeyTypeRSA\b`, fixed("RSA")),
		rule(`\bkSecAttrKeyTypeECSECPrimeRandom\b|\bkSecAttrKeyTypeEC\b`, fixed("ECDSA")),
		rule(`\bP(256|384|521)\.Signing\b`, fixed("ECDSA")),
		rule(`\bP(256|384|521)\.KeyAgreement\b`, func(m []string) []string { return []string{"ECDH-P" + m[1]} }),
		rule(`\bCurve25519\.KeyAgreement\b`, fixed("X25519")),
		rule(`\bCurve25519\.Signing\b`, fixed("Ed25519")),
		rule(`\bInsecure\.(MD5|SHA1)\b`, func(m []string) []string { return []string{map[string]string{"MD5": "MD5", "SHA1": "SHA-1"}[m[1]]} }),
		rule(`\bMLKEM768\b`, fixed("ML-KEM-768")),
		rule(`\bMLKEM1024\b`, fixed("ML-KEM-1024")),
	},
	"rust": {
		rule(`\bRsaPrivateKey::new\(`, fixed("RSA")),
		rule(`\bp256::ecdsa\b|\bp384::ecdsa\b`, fixed("ECDSA")),
		rule(`\bx25519_dalek\b`, fixed("X25519")),
		rule(`\bMd5::new\(`, fixed("MD5")),
		rule(`\bSha1::new\(`, fixed("SHA-1")),
	},
}

var hardcodedKey = regexp.MustCompile(`-----BEGIN (?:(RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----`)

var codeLang = map[string]string{
	".go": "go", ".py": "python", ".java": "java", ".kt": "java", ".scala": "java",
	".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".jsx": "js",
	".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".cs": "cs", ".rs": "rust",
	".php": "php", ".rb": "ruby", ".swift": "swift",
}

func detectCode(name string, data []byte, o Options) *Finding {
	if o.NoCode {
		return nil
	}
	lang, ok := codeLang[strings.ToLower(filepath.Ext(name))]
	if !ok {
		return nil
	}
	src := string(data)
	type hit struct {
		line  int
		names []string
		match string
	}
	var hits []hit
	for _, r := range codeRules[lang] {
		for _, idx := range r.re.FindAllStringSubmatchIndex(src, 20) {
			var m []string
			for i := 0; i+1 < len(idx); i += 2 {
				if idx[i] < 0 {
					m = append(m, "")
				} else {
					m = append(m, src[idx[i]:idx[i+1]])
				}
			}
			hits = append(hits, hit{line: 1 + strings.Count(src[:idx[0]], "\n"), names: r.algo(m), match: strings.TrimSpace(m[0])})
		}
	}
	var hardcoded int
	for _, idx := range hardcodedKey.FindAllStringSubmatchIndex(src, 20) {
		kind := ""
		if idx[2] >= 0 {
			kind = src[idx[2]:idx[3]]
		}
		names := map[string][]string{"RSA": {"RSA"}, "EC": {"ECDSA"}, "DSA": {"DSA"}}[kind]
		hits = append(hits, hit{line: 1 + strings.Count(src[:idx[0]], "\n"), names: names, match: "hardcoded private key"})
		hardcoded++
	}
	if len(hits) == 0 {
		return nil
	}
	// Report in source order.
	for i := 1; i < len(hits); i++ {
		for j := i; j > 0 && hits[j].line < hits[j-1].line; j-- {
			hits[j], hits[j-1] = hits[j-1], hits[j]
		}
	}
	f := &Finding{Format: FormatCode, Migrate: MigrateManual, Line: hits[0].line}
	seen := map[string]bool{}
	var lines []string
	for _, h := range hits {
		for _, n := range h.names {
			if n != "" && !seen[n] {
				seen[n] = true
				f.add(n)
			}
		}
		if len(lines) < 10 {
			lines = append(lines, fmt.Sprintf("line %d: %s → %s", h.line, h.match, strings.Join(h.names, ", ")))
		}
	}
	f.Detail = strings.Join(lines, "; ")
	f.label("language", lang)
	if hardcoded > 0 {
		f.label("key_unencrypted", "yes")
		f.minRisk = max(f.minRisk, algo.RiskHigh)
		f.Advice = "Private key embedded in source code: remove it, rotate it, and load keys from a KMS or secret store."
	}
	return f
}
