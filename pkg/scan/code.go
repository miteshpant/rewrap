package scan

import (
	"fmt"
	"math"
	"sort"

	"github.com/miteshpant/rewrap/pkg/srcan"

	"github.com/miteshpant/rewrap/pkg/algo"
	"path/filepath"
	"regexp"
	"strings"
)

// FormatCode is reported for source files that call cryptographic APIs.
const FormatCode = "Source code"

// classicalKeyAgreement are the key agreements a hybrid pairs with ML-KEM.
var classicalKeyAgreement = map[string]bool{"X25519": true, "X448": true, "ECDH": true, "ECDH-P256": true, "ECDH-P384": true, "ECDH-P521": true}

var (
	// In a tls.Config literal or assigned: c.CurvePreferences = [...].
	goCurvePrefs = regexp.MustCompile(`CurvePreferences\s*(?::|=)\s*\[\]tls\.CurveID\{([^}]*)\}`)
	goCurveNames = regexp.MustCompile(`tls\.(\w+)`)
	goCurve      = map[string]string{"X25519": "X25519", "CurveP256": "ECDH-P256", "CurveP384": "ECDH-P384", "CurveP521": "ECDH-P521"}
)

type codeRule struct {
	re *regexp.Regexp
	// algo returns the algorithm for a match (submatches available).
	algo func(m []string) []string
}

func fixed(names ...string) func([]string) []string { return func([]string) []string { return names } }

func rule(pattern string, f func([]string) []string) codeRule {
	return codeRule{regexp.MustCompile(pattern), f}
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

// syntaxAware languages are analyzed by pkg/srcan instead of patterns.
var syntaxAware = map[string]bool{"go": true, "python": true, "java": true, "js": true}

var codeRules = map[string][]codeRule{
	"c": {
		rule(`\bRSA_generate_key(?:_ex)?\(|\bEVP_PKEY_RSA\b`, fixed("RSA")),
		rule(`\bEC_KEY_new_by_curve_name\(|\bEVP_PKEY_EC\b`, fixed("ECDSA")),
		// OpenSSL 3 key generation by name.
		rule(`\bEVP_RSA_gen\(|\bEVP_PKEY_(?:Q_keygen|CTX_new_from_name)\([^;]*?"RSA(?:-PSS)?"`, fixed("RSA")),
		rule(`\bEVP_EC_gen\(|\bEVP_PKEY_(?:Q_keygen|CTX_new_from_name)\([^;]*?"EC"`, fixed("ECDSA")),
		rule(`\bEVP_des_ede3?_\w+\(`, fixed("3DES")),
		rule(`\bEVP_rc4\(`, fixed("RC4")),
		rule(`\bEVP_aes_\d+_ecb\(`, fixed("AES-ECB")),
		rule(`\bDH_new\(|\bDH_generate_parameters(?:_ex)?\(|\bEVP_PKEY_DH\b|\bDH_generate_key\(`, fixed("Diffie-Hellman")),
		rule(`\bDSA_new\(|\bDSA_generate_parameters(?:_ex)?\(|\bEVP_PKEY_DSA\b`, fixed("DSA")),
		rule(`\bEVP_bf_\w+\(|\bBF_set_key\(`, fixed("Blowfish")),
		rule(`\bEVP_rc2_\w+\(`, fixed("RC2")),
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
		rule(`\bDSA\.Create\(|\bDSACryptoServiceProvider\b`, fixed("DSA")),
		rule(`\bRC2\.Create\(|\bRC2CryptoServiceProvider\b`, fixed("RC2")),
		rule(`\bnew ECDiffieHellmanCng\(`, fixed("ECDH")),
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
		rule(`\bRsaPrivateKey::new\((?:[^,()]*,\s*(\d+)\s*\))?`, func(m []string) []string {
			if m[1] != "" {
				return []string{"RSA-" + m[1]}
			}
			return []string{"RSA"}
		}),
		rule(`\bring::signature::RsaKeyPair\b|\bRsaKeyPair::from_(?:pkcs8|der)\(`, fixed("RSA")),
		rule(`\bring::signature::ECDSA_P256_\w+|\bECDSA_P256_SHA256_\w+`, fixed("ECDSA-P256")),
		rule(`\bring::signature::ECDSA_P384_\w+|\bECDSA_P384_SHA384_\w+`, fixed("ECDSA-P384")),
		rule(`\bring::agreement::X25519\b|\bagreement::X25519\b`, fixed("X25519")),
		rule(`\bring::agreement::ECDH_P256\b|\bagreement::ECDH_P256\b`, fixed("ECDH-P256")),
		rule(`\bdes::(?:TdesEde3|TdesEde2|TdesEee3|TdesEee2)\b`, fixed("3DES")),
		rule(`\bdes::Des\b`, fixed("DES-CBC")),
		rule(`\bp256::ecdsa\b|\bp384::ecdsa\b`, fixed("ECDSA")),
		rule(`\bx25519_dalek\b`, fixed("X25519")),
		rule(`\bMd5::new\(`, fixed("MD5")),
		rule(`\bSha1::new\(`, fixed("SHA-1")),
	},
}

var hardcodedKey = regexp.MustCompile(`-----BEGIN (?:(RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----`)

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{40,}`)

// keyBodyFollows reports whether text after a PEM header holds what looks
// like a key's base64 body.
func keyBodyFollows(after string) bool {
	if i := strings.Index(after, "-----BEGIN"); i >= 0 {
		after = after[:i] // the next header: this one had no body
	}
	return base64Run.MatchString(after)
}

// placeholderBody reports whether the text after a PEM header is a
// made-up body ("MIIEow...test0000000", "AAAA..."), not a key: a key's
// body is random base64, with about six bits of entropy per character.
func placeholderBody(after string) bool {
	if i := strings.Index(after, "-----END"); i >= 0 {
		after = after[:i]
	}
	after = strings.NewReplacer(`\n`, "", `\r`, "").Replace(after)
	var counts [256]int
	n, run, longest := 0, 0, 0
	var last byte
	for i := 0; i < len(after); i++ {
		c := after[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			continue
		}
		counts[c]++
		n++
		if c == last {
			run++
		} else {
			run, last = 1, c
		}
		longest = max(longest, run)
	}
	if n < 40 {
		return false
	}
	if longest >= 16 {
		return true // AAAAAAAAAAAAAAAA, 0000000000000000: a filler
	}
	entropy := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(n)
			entropy -= p * math.Log2(p)
		}
	}
	return entropy < 4
}

var codeLang = map[string]string{
	".go": "go", ".py": "python", ".java": "java", ".kt": "java", ".scala": "java",
	".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".jsx": "js",
	".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".cs": "cs", ".rs": "rust",
	".php": "php", ".rb": "ruby", ".swift": "swift",
}

// maskComments blanks out the comments of a C-like, PHP, Ruby, Swift or
// Rust file (keeping line breaks, so offsets and lines stay) and reports
// which offsets lie inside a string literal.
func maskComments(lang, src string) (string, func(int) bool) {
	b := []byte(src)
	var strs [][2]int
	hash := lang == "php" || lang == "ruby" // # line comments
	slash := lang != "ruby"
	single := lang == "php" || lang == "ruby" || lang == "c" // 'x' is a string or a char
	blank := func(from, to int) {
		for k := from; k < to && k < len(b); k++ {
			if b[k] != '\n' {
				b[k] = ' '
			}
		}
	}
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case slash && c == '/' && i+1 < len(b) && b[i+1] == '/', hash && c == '#' && !(lang == "php" && i+1 < len(b) && b[i+1] == '['):
			j := i
			for j < len(b) && b[j] != '\n' {
				j++
			}
			blank(i, j)
			i = j
		case slash && c == '/' && i+1 < len(b) && b[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			end := len(b)
			if j >= 0 {
				end = i + 2 + j + 2
			}
			blank(i, end)
			i = end
		case lang == "ruby" && c == '=' && strings.HasPrefix(src[i:], "=begin") && (i == 0 || b[i-1] == '\n'):
			j := strings.Index(src[i:], "\n=end")
			end := len(b)
			if j >= 0 {
				end = i + j + 5
			}
			blank(i, end)
			i = end
		case c == '"' || single && c == '\'':
			q := c
			triple := q == '"' && strings.HasPrefix(src[i:], `"""`)
			j := i + 1
			if triple {
				j = i + 3
			}
			for j < len(b) {
				if b[j] == '\\' {
					j += 2
					continue
				}
				if triple {
					if strings.HasPrefix(src[j:], `"""`) {
						j += 3
						break
					}
				} else if b[j] == q || b[j] == '\n' && q == '\'' {
					j++
					break
				}
				j++
			}
			strs = append(strs, [2]int{i, min(j, len(b))})
			i = j
		default:
			i++
		}
	}
	return string(b), func(off int) bool {
		k := sort.Search(len(strs), func(k int) bool { return strs[k][1] > off })
		return k < len(strs) && strs[k][0] < off
	}
}

// isCodeName reports a file name the source code detector reads.
func isCodeName(name string) bool {
	_, ok := codeLang[strings.ToLower(filepath.Ext(name))]
	return ok
}

// configName reports a file name that is likely a server configuration or
// a dependency manifest.
func configName(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	switch strings.ToLower(filepath.Ext(name)) {
	case ".conf", ".cnf", ".cfg", ".yaml", ".yml", ".toml", ".xml", ".gradle", ".kts", ".json", ".mod":
		return true
	}
	return strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "caddyfile") || strings.HasPrefix(base, "requirements") ||
		strings.HasPrefix(base, "constraints") || base == "pipfile" || base == ".nvmrc" || base == ".node-version"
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
		// op: the hit is an operation (a call, a key in the code, a TLS
		// setting), not only an algorithm's name (a constant or type).
		op bool
	}
	var hits []hit
	if syntaxAware[lang] {
		// Comments and strings are skipped, imports resolved and key sizes,
		// curves and modes read from the arguments (pkg/srcan).
		for _, h := range srcan.Analyze(lang, src) {
			hits = append(hits, hit{line: h.Line, names: h.Names, match: h.Match, op: true})
		}
	}
	// Pattern languages: comments are blanked out and a match that starts
	// inside a string literal is text, not a call.
	code, inString := src, func(int) bool { return false }
	if len(codeRules[lang]) > 0 {
		code, inString = maskComments(lang, src)
	}
	for _, r := range codeRules[lang] {
		for _, idx := range r.re.FindAllStringSubmatchIndex(code, 20) {
			if inString(idx[0]) {
				continue
			}
			var m []string
			for i := 0; i+1 < len(idx); i += 2 {
				if idx[i] < 0 {
					m = append(m, "")
				} else {
					m = append(m, src[idx[i]:idx[i+1]])
				}
			}
			match := strings.TrimSpace(m[0])
			hits = append(hits, hit{line: 1 + strings.Count(src[:idx[0]], "\n"), names: r.algo(m), match: match, op: isOperation(code, idx[0], idx[1])})
		}
	}
	// Go: an explicit tls.Config CurvePreferences without the hybrid group
	// keeps every connection on classical key exchange (Go 1.24's default
	// already prefers X25519MLKEM768).
	if lang == "go" {
		for _, m := range goCurvePrefs.FindAllStringSubmatchIndex(src, 20) {
			list := src[m[2]:m[3]]
			if strings.Contains(list, "X25519MLKEM768") {
				continue
			}
			var names []string
			for _, c := range goCurveNames.FindAllStringSubmatch(list, -1) {
				if n := goCurve[c[1]]; n != "" {
					names = append(names, n)
				}
			}
			if len(names) > 0 {
				hits = append(hits, hit{line: 1 + strings.Count(src[:m[0]], "\n"), names: names, match: "tls.Config CurvePreferences without X25519MLKEM768", op: true})
			}
		}
	}
	var hardcoded int
	for _, idx := range hardcodedKey.FindAllStringSubmatchIndex(src, 20) {
		// Code that names the header to recognise PEM ("starts with
		// -----BEGIN PRIVATE KEY-----") holds no key: a key's body,
		// base64 in lines of 64, follows its header (QA SCAN-7).
		if !keyBodyFollows(src[idx[1]:min(len(src), idx[1]+400)]) || placeholderBody(src[idx[1]:min(len(src), idx[1]+8192)]) {
			continue
		}
		kind := ""
		if idx[2] >= 0 {
			kind = src[idx[2]:idx[3]]
		}
		names := map[string][]string{"RSA": {"RSA"}, "EC": {"ECDSA"}, "DSA": {"DSA"}}[kind]
		hits = append(hits, hit{line: 1 + strings.Count(src[:idx[0]], "\n"), names: names, match: "hardcoded private key", op: true})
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
	// A file that uses ML-KEM and classical key agreement together builds a
	// hybrid (X25519 + ML-KEM-768, as every post-quantum guide recommends):
	// its classical half is not a quantum exposure. Decided per file, so a
	// file using the two for unrelated things is under-reported (a limit,
	// docs/scanning.md). RSA and signatures are judged as before.
	hybrid, hybridSig := false, false
	for _, h := range hits {
		for _, n := range h.names {
			hybrid = hybrid || strings.HasPrefix(n, "ML-KEM")
			hybridSig = hybridSig || strings.HasPrefix(n, "ML-DSA")
		}
	}
	seen := map[string]bool{}
	var lines []string
	for _, h := range hits {
		for _, n := range h.names {
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			if hybrid && classicalKeyAgreement[n] {
				f.addInfo(algo.Info{Name: n + " (hybrid with ML-KEM)", Kind: algo.Asymmetric, Risk: algo.RiskNone})
				f.label("hybrid", "yes")
				continue
			}
			// Ed25519 or ECDSA beside ML-DSA: a hybrid signature, which holds
			// while either does. RSA is never exempt: it may be encryption.
			if hybridSig && (strings.HasPrefix(n, "Ed25519") || strings.HasPrefix(n, "Ed448") || strings.HasPrefix(n, "ECDSA")) {
				f.addInfo(algo.Info{Name: n + " (hybrid with ML-DSA)", Kind: algo.Signature, Risk: algo.RiskNone})
				f.label("hybrid", "yes")
				continue
			}
			f.add(n)
		}
		if len(lines) < 10 {
			lines = append(lines, fmt.Sprintf("line %d: %s → %s", h.line, h.match, strings.Join(h.names, ", ")))
		}
	}
	f.Detail = strings.Join(lines, "; ")
	// The finding's line is the line of its riskiest hit, an operation
	// before a mere name, not the first line that names any algorithm: a
	// file whose ML-KEM call comes before its ECDSA call is reported at the
	// ECDSA call (review: exact line numbers).
	// Ranked by: an operation, then quantum-vulnerable, then risk; the
	// earliest such hit wins a tie.
	rank := func(h hit) int {
		r, qv := algo.RiskNone, 0
		for _, n := range h.names {
			if n == "" || (hybrid && classicalKeyAgreement[n]) || (hybridSig && (strings.HasPrefix(n, "Ed25519") || strings.HasPrefix(n, "Ed448") || strings.HasPrefix(n, "ECDSA"))) {
				continue
			}
			c := algo.Classify(n)
			r = max(r, c.Risk)
			if c.QuantumVulnerable {
				qv = 1
			}
		}
		op := 0
		if h.op {
			op = 1
		}
		return op*1000 + qv*100 + int(r)
	}
	best, bestRank, anyOp := hits[0].line, -1, false
	for _, h := range hits {
		anyOp = anyOp || h.op
		if r := rank(h); r > bestRank {
			best, bestRank = h.line, r
		}
	}
	f.Line = best
	// Only names, no operation: a constant or type that names an algorithm
	// (EVP_PKEY_RSA, kSecAttrKeyTypeRSA) is weaker evidence than a call.
	// Marked, not hidden (review: algorithm named, no operation).
	if !anyOp {
		f.label("operation", "none")
		f.Detail += "; the algorithm is named here, but no operation using it was found"
	}
	for _, h := range hits {
		if len(f.Lines) == 0 || f.Lines[len(f.Lines)-1] != h.line {
			f.Lines = append(f.Lines, h.line)
		}
	}
	if len(f.Lines) < 2 {
		f.Lines = nil
	}
	f.label("language", lang)
	if hardcoded > 0 {
		f.label("key_unencrypted", "yes")
		f.minRisk = max(f.minRisk, algo.RiskHigh)
		f.Advice = "Private key embedded in source code: remove it, rotate it, and load keys from a KMS or secret store."
	}
	return f
}

// isOperation reports whether the pattern match code[start:end] uses an
// algorithm rather than only naming it (review PF-5): a call
// (RSA_generate_key(...), new RSACryptoServiceProvider(2048)), a method or
// member reached through it (OpenSSL::PKey::RSA.new, Digest::MD5.hexdigest,
// P256.Signing.PrivateKey(), SigningKey::random), or a constant passed to a
// call or set as a value in a key's attributes (EVP_PKEY_CTX_new_id(
// EVP_PKEY_RSA, NULL), kSecAttrKeyType: kSecAttrKeyTypeRSA). A constant
// that is compared (t == EVP_PKEY_RSA) or only assigned to a variable is a
// name.
func isOperation(code string, start, end int) bool {
	match := code[start:end]
	after := strings.TrimLeft(code[end:], " \t")
	before := strings.TrimRight(code[:start], " \t")
	if strings.HasPrefix(after, "==") || strings.HasPrefix(after, "!=") || strings.HasSuffix(before, "==") || strings.HasSuffix(before, "!=") {
		return false
	}
	if strings.Contains(match, "(") {
		return true
	}
	if strings.HasPrefix(after, "(") || strings.HasPrefix(after, ".") || strings.HasPrefix(after, "::") || strings.HasPrefix(after, "{") {
		return true
	}
	if strings.HasSuffix(before, "new") || strings.HasSuffix(before, ",") || (strings.HasSuffix(before, ":") && !strings.HasSuffix(before, "::")) {
		return true
	}
	if strings.HasSuffix(before, "(") {
		// An argument of a call, not a parenthesised expression after a
		// keyword (return (x), if (x)).
		b := strings.TrimRight(before[:len(before)-1], " \t")
		i := len(b)
		for i > 0 && (isIdent(b[i-1])) {
			i--
		}
		switch b[i:] {
		case "", "return", "if", "while", "switch", "case", "sizeof", "assert":
			return false
		}
		return true
	}
	return false
}

func isIdent(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
