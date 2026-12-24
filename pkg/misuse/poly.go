package misuse

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/srcan"
)

// Python and Java misuse rules, on pkg/srcan's syntax (calls, arguments,
// imports, constants and simple assignments). Each rule is measured on the
// labelled corpus in testdata/corpus like the Go rules.

// Language of a rule, from its ID prefix.
func ruleLang(id string) string {
	switch {
	case strings.HasPrefix(id, "py-"):
		return "Python"
	case strings.HasPrefix(id, "java-"):
		return "Java"
	}
	return "Go"
}

var polySecretName = regexp.MustCompile(`(?i)(key|secret|token|passw|nonce|(^|_)iv($|_)|salt|otp|pin($|_)|session|csrf|api_?key)`)

var ignoreAny = regexp.MustCompile(`rewrap:ignore\s+([a-z0-9-]+)`)

type poly struct {
	f      *srcan.File
	name   string
	lines  []string
	out    []Finding
	seen   map[string]bool
	assign map[string][]srcan.Tok // variable -> the expression it was assigned (last)
}

func (p *poly) add(rule string, line int, format string, args ...any) {
	for _, l := range []int{line, line - 1} {
		if l >= 1 && l <= len(p.lines) {
			for _, m := range ignoreAny.FindAllStringSubmatch(p.lines[l-1], -1) {
				if m[1] == rule {
					return
				}
			}
		}
	}
	k := fmt.Sprintf("%s:%d", rule, line)
	if p.seen[k] {
		return
	}
	p.seen[k] = true
	p.out = append(p.out, Finding{Rule: rule, File: p.name, Line: line, Message: fmt.Sprintf(format, args...)})
}

// addCritical adds a finding at critical risk whatever its rule's (a fixed
// AEAD nonce: as severe as Go's go-static-nonce).
func (p *poly) addCritical(rule string, line int, format string, args ...any) {
	n := len(p.out)
	p.add(rule, line, format, args...)
	if len(p.out) > n {
		p.out[n].Risk = algo.RiskCritical
	}
}

// assignments records name = <expression> up to the end of the statement.
func (p *poly) assignments() {
	t := p.f.Toks
	for i := 1; i+1 < len(t); i++ {
		if t[i].Kind != srcan.Punct || t[i].Text != "=" || t[i-1].Kind != srcan.Ident {
			continue
		}
		// A statement, not a keyword argument: Python's name starts its
		// line; in Java it follows a type, a statement end or a brace.
		if i >= 2 {
			prev := t[i-2]
			if p.f.Lang == "python" && prev.Line == t[i-1].Line && prev.Text != ";" {
				continue
			}
			if p.f.Lang == "java" && prev.Kind == srcan.Punct && prev.Text != ";" && prev.Text != "{" && prev.Text != "}" && prev.Text != "]" && prev.Text != ">" {
				continue
			}
		}
		j := i + 1
		depth := 0
		for ; j < len(t); j++ {
			if t[j].Kind == srcan.Punct {
				switch t[j].Text {
				case "(", "[", "{":
					depth++
				case ")", "]", "}":
					depth--
				case ";":
					if depth <= 0 {
						goto done
					}
				}
			}
			if depth <= 0 && j > i+1 && t[j].Line != t[j-1].Line && p.f.Lang == "python" {
				break
			}
			if depth < 0 {
				break
			}
		}
	done:
		p.assign[t[i-1].Text] = t[i+1 : j]
	}
}

// staticBytes reports whether an expression is a fixed byte value:
// b"..." (optionally * n), bytes(n), bytearray(n), "...".encode() (Python);
// new byte[n], new byte[]{...}, "...".getBytes() (Java); or a variable
// assigned one of these and never filled in afterwards.
func (p *poly) staticBytes(toks []srcan.Tok, depth int) bool {
	if len(toks) == 0 || depth > 3 {
		return false
	}
	first := toks[0]
	switch p.f.Lang {
	case "python":
		switch {
		case first.Kind == srcan.String && strings.Contains(first.Prefix, "b"):
			return true
		case first.Kind == srcan.String && len(toks) >= 4 && toks[1].Text == "." && (toks[2].Text == "encode"):
			return true
		case first.Kind == srcan.Ident && (first.Text == "bytes" || first.Text == "bytearray") && len(toks) >= 3 && toks[1].Text == "(" && (toks[2].Kind == srcan.Number || toks[2].Kind == srcan.String):
			return true
		case first.Kind == srcan.Ident && len(toks) == 1:
			if v, ok := p.assign[first.Text]; ok {
				return p.staticBytes(v, depth+1) && !p.filled(first.Text)
			}
		}
	case "java":
		switch {
		case first.Text == "new" && len(toks) >= 3 && toks[1].Text == "byte" && toks[2].Text == "[":
			return true
		case first.Kind == srcan.String && len(toks) >= 3 && toks[1].Text == "." && toks[2].Text == "getBytes":
			return true
		case first.Kind == srcan.Ident && len(toks) == 1:
			if v, ok := p.assign[first.Text]; ok {
				return p.staticBytes(v, depth+1) && !p.filled(first.Text)
			}
			if s, ok := p.f.Strs[first.Text]; ok && s != "" {
				return false // a String constant is not bytes
			}
		case first.Kind == srcan.Ident && len(toks) >= 4 && toks[1].Text == "." && toks[2].Text == "getBytes":
			_, isConst := p.f.Strs[first.Text]
			return isConst
		}
	}
	return false
}

// filled reports whether a buffer is filled by a random source after its
// creation: random.nextBytes(iv), os.urandom, secrets, readinto.
func (p *poly) filled(name string) bool {
	for _, c := range p.f.Calls {
		fn := c.Name[strings.LastIndex(c.Name, ".")+1:]
		if fn == "nextBytes" || fn == "readinto" || fn == "getrandom" || fn == "RAND_bytes" {
			for _, a := range c.Args {
				if srcan.Has(a.Toks, name) {
					return true
				}
			}
		}
	}
	return false
}

func lastPart(n string) string { return n[strings.LastIndex(n, ".")+1:] }

// CheckPython analyzes one Python file.
func CheckPython(name string, src []byte) []Finding {
	p := &poly{f: srcan.Parse("python", string(src)), name: name, lines: strings.Split(string(src), "\n"), seen: map[string]bool{}, assign: map[string][]srcan.Tok{}}
	p.assignments()
	f := p.f
	pycrypto := func(n, mod string) bool {
		return strings.Contains(n, "Crypto.Cipher."+mod) || strings.Contains(n, "Cryptodome.Cipher."+mod) || strings.HasPrefix(n, mod+".")
	}
	for _, c := range f.Calls {
		n := c.Full
		fn := lastPart(n)
		switch {
		// ECB
		case strings.HasSuffix(n, "modes.ECB"):
			p.add("py-ecb-mode", c.Line, "%s(): ECB mode", c.Name)
		case fn == "new" && (pycrypto(n, "AES") || pycrypto(n, "DES3") || pycrypto(n, "DES") || pycrypto(n, "Blowfish")):
			mode := c.Arg(1, "mode")
			if srcan.Has(mode, "MODE_ECB") {
				p.add("py-ecb-mode", c.Line, "%s(…, MODE_ECB)", c.Name)
			}
			if p.staticBytes(c.Arg(0, "key"), 0) {
				p.add("py-hardcoded-key", c.Line, "%s() with a key written in the source", c.Name)
			}
			// An AEAD mode's nonce, reused, leaks plaintexts and the
			// authentication key: critical, as in Go.
			aead := srcan.Has(mode, "MODE_GCM") || srcan.Has(mode, "MODE_CCM") || srcan.Has(mode, "MODE_EAX") || srcan.Has(mode, "MODE_OCB") || srcan.Has(mode, "MODE_SIV")
			add := p.add
			if aead {
				add = p.addCritical
			}
			for _, k := range []string{"iv", "nonce"} {
				if p.staticBytes(c.Arg(-1, k), 0) {
					add("py-static-iv", c.Line, "%s(…, %s=fixed bytes)", c.Name, k)
				}
			}
			if len(c.Args) >= 3 && c.Args[2].Key == "" && p.staticBytes(c.Args[2].Toks, 0) {
				add("py-static-iv", c.Line, "%s(…) with a fixed IV", c.Name)
			}
		case strings.Contains(n, "modes.") && (fn == "CBC" || fn == "CTR" || fn == "CFB" || fn == "OFB" || fn == "GCM" || fn == "CFB8"):
			if p.staticBytes(c.Arg(0, "initialization_vector"), 0) || p.staticBytes(c.Arg(0, "nonce"), 0) {
				if fn == "GCM" {
					p.addCritical("py-static-iv", c.Line, "%s() with a fixed nonce", c.Name)
				} else {
					p.add("py-static-iv", c.Line, "%s() with a fixed IV or nonce", c.Name)
				}
			}
		case strings.HasSuffix(n, "algorithms.AES") || strings.HasSuffix(n, "algorithms.ChaCha20") || fn == "Fernet" || fn == "AESGCM" || fn == "ChaCha20Poly1305" || fn == "AESCCM":
			if p.staticBytes(c.Arg(0, "key"), 0) {
				p.add("py-hardcoded-key", c.Line, "%s() with a key written in the source", c.Name)
			}
		// Key sizes
		case strings.HasSuffix(n, "rsa.generate_private_key"):
			if bits, ok := f.Int(c.Arg(1, "key_size")); ok && bits < 2048 {
				p.add("py-weak-rsa", c.Line, "RSA key of %d bits", bits)
			}
		case strings.HasSuffix(n, "dsa.generate_private_key"):
			if bits, ok := f.Int(c.Arg(0, "key_size")); ok && bits < 2048 {
				p.add("py-weak-rsa", c.Line, "DSA key of %d bits", bits)
			}
		case strings.HasSuffix(n, "RSA.generate") && strings.Contains(n, "PublicKey") || n == "rsa.newkeys":
			if bits, ok := f.Int(c.Arg(0, "bits")); ok && bits < 2048 {
				p.add("py-weak-rsa", c.Line, "RSA key of %d bits", bits)
			}
		// TLS
		case n == "ssl._create_unverified_context" || n == "ssl._create_stdlib_context":
			p.add("py-tls-insecure", c.Line, "%s(): certificates are not verified", c.Name)
		// KDF
		case n == "hashlib.pbkdf2_hmac":
			h, _ := f.Str(c.Arg(0, "hash_name"))
			if it, ok := f.Int(c.Arg(3, "iterations")); ok && it < pbkdf2Min(h) {
				p.add("py-weak-kdf", c.Line, "PBKDF2-%s with %d iterations", strings.ToUpper(h), it)
			}
		case fn == "PBKDF2HMAC":
			alg := srcan.Text(c.Arg(0, "algorithm"))
			if it, ok := f.Int(c.Arg(3, "iterations")); ok && it < pbkdf2Min(alg) {
				p.add("py-weak-kdf", c.Line, "PBKDF2HMAC with %d iterations", it)
			}
		case fn == "PBKDF2" && strings.Contains(n, "KDF"):
			it, ok := f.Int(c.Arg(3, "count"))
			if !ok && len(c.Arg(3, "count")) == 0 {
				it, ok = 1000, true // PyCryptodome's default
			}
			if ok && it < pbkdf2Min(srcan.Text(c.Arg(-1, "hmac_hash_module"))) {
				p.add("py-weak-kdf", c.Line, "PBKDF2 with %d iterations", it)
			}
		}
		// verify=False on any HTTP client call.
		for _, a := range c.Args {
			if a.Key == "verify" && len(a.Toks) == 1 && a.Toks[0].Text == "False" {
				p.add("py-tls-insecure", c.Line, "%s(…, verify=False): certificates are not verified", c.Name)
			}
			if a.Key == "cert_reqs" && len(a.Toks) >= 1 && (strings.Contains(srcan.Text(a.Toks), "CERT_NONE")) {
				p.add("py-tls-insecure", c.Line, "%s(…, cert_reqs=CERT_NONE)", c.Name)
			}
		}
	}
	// x.check_hostname = False, x.verify_mode = ssl.CERT_NONE
	t := f.Toks
	for i := 2; i+1 < len(t); i++ {
		if t[i].Text != "=" || t[i].Kind != srcan.Punct || t[i-2].Text != "." {
			continue
		}
		attr := t[i-1].Text
		val := t[i+1].Text
		if attr == "check_hostname" && val == "False" || attr == "verify_mode" && i+3 < len(t) && t[i+3].Text == "CERT_NONE" {
			p.add("py-tls-insecure", t[i].Line, "%s set to disable verification", attr)
		}
	}
	// secret = random.choice(...) / ''.join(random.choice(...) for ...)
	for name, expr := range p.assign {
		if !polySecretName.MatchString(name) {
			continue
		}
		for _, c := range f.Calls {
			if f.Imports["random"] != "random" && !strings.HasPrefix(c.Full, "random.") {
				continue
			}
			if strings.HasPrefix(c.Full, "random.") && c.Full != "random.SystemRandom" && within(expr, c.Line, c.Name) {
				p.add("py-insecure-random", c.Line, "%s made with %s(): predictable", name, c.Name)
			}
		}
	}
	return p.out
}

// within reports whether a call (by line and name) appears in an expression.
func within(expr []srcan.Tok, line int, name string) bool {
	head := name[:strings.Index(name+".", ".")]
	for i, t := range expr {
		if t.Line == line && t.Kind == srcan.Ident && t.Text == head && (i == 0 || expr[i-1].Text != ".") {
			return true
		}
	}
	return false
}

func pbkdf2Min(h string) int64 {
	u := strings.ToUpper(h)
	switch {
	case strings.Contains(u, "SHA512"), strings.Contains(u, "SHA-512"):
		return 210_000
	case strings.Contains(u, "SHA1"), strings.Contains(u, "SHA-1"):
		return 1_300_000
	case strings.Contains(u, "SHA256"), strings.Contains(u, "SHA-256"):
		return 600_000
	}
	return 210_000 // hash unknown here: the lowest of the recommendations
}

// CheckJava analyzes one Java or Kotlin file.
func CheckJava(name string, src []byte) []Finding {
	p := &poly{f: srcan.Parse("java", string(src)), name: name, lines: strings.Split(string(src), "\n"), seen: map[string]bool{}, assign: map[string][]srcan.Tok{}}
	p.assignments()
	f := p.f
	kdfMin := int64(210_000)
	for _, c := range f.Calls {
		if lastPart(c.Name) == "getInstance" && strings.HasSuffix(c.Recv, "SecretKeyFactory") {
			if s, ok := f.Str(c.Arg(0, "")); ok {
				kdfMin = pbkdf2Min(s)
			}
		}
	}
	randoms := map[string]bool{} // variables holding java.util.Random
	for v, vc := range f.Vars {
		if vc.Name == "new Random" || vc.Name == "new java.util.Random" {
			randoms[v] = true
		}
	}
	for _, c := range f.Calls {
		n := c.Name
		switch {
		case strings.HasSuffix(n, "Cipher.getInstance"):
			s, ok := f.Str(c.Arg(0, ""))
			if !ok {
				continue
			}
			parts := strings.Split(strings.ToUpper(s), "/")
			block := parts[0] == "AES" || parts[0] == "DES" || parts[0] == "DESEDE" || parts[0] == "BLOWFISH" || strings.HasPrefix(parts[0], "AES_")
			if block && (len(parts) == 1 || parts[1] == "ECB") {
				p.add("java-ecb-mode", c.Line, "Cipher.getInstance(%q): ECB mode", s)
			}
		case n == "new IvParameterSpec" || n == "new javax.crypto.spec.IvParameterSpec":
			if p.staticBytes(c.Arg(0, ""), 0) {
				p.add("java-static-iv", c.Line, "IvParameterSpec with a fixed IV")
			}
		case n == "new GCMParameterSpec":
			if p.staticBytes(c.Arg(1, ""), 0) {
				p.addCritical("java-static-iv", c.Line, "GCMParameterSpec with a fixed nonce")
			}
		case n == "new SecretKeySpec" || n == "new javax.crypto.spec.SecretKeySpec":
			if p.staticBytes(c.Arg(0, ""), 0) {
				p.add("java-hardcoded-key", c.Line, "SecretKeySpec with a key written in the source")
			}
		case lastPart(n) == "initialize":
			v := c.Recv
			if vc, ok := f.Vars[v]; ok && strings.HasSuffix(vc.Name, "KeyPairGenerator.getInstance") {
				alg, _ := f.Str(vc.Arg(0, ""))
				if bits, ok := f.Int(c.Arg(0, "")); ok && bits < 2048 && (strings.EqualFold(alg, "RSA") || strings.EqualFold(alg, "DSA") || strings.EqualFold(alg, "DH")) {
					p.add("java-weak-rsa", c.Line, "%s key of %d bits", strings.ToUpper(alg), bits)
				}
			}
		case n == "new PBEKeySpec" || n == "new javax.crypto.spec.PBEKeySpec":
			if it, ok := f.Int(c.Arg(2, "")); ok && it < kdfMin {
				p.add("java-weak-kdf", c.Line, "PBEKeySpec with %d iterations", it)
			}
		case lastPart(n) == "nextBytes" && (randoms[c.Recv] || strings.HasPrefix(n, "new Random")):
			p.add("java-insecure-random", c.Line, "java.util.Random.nextBytes(): predictable bytes")
		case n == "new NoopHostnameVerifier" || n == "new TrustAllStrategy":
			p.add("java-tls-trust-all", c.Line, "%s(): any certificate or host name is accepted", strings.TrimPrefix(n, "new "))
		case lastPart(n) == "setHostnameVerifier" || lastPart(n) == "setDefaultHostnameVerifier" || lastPart(n) == "hostnameVerifier":
			a := c.Arg(len(c.Args)-1, "")
			if len(a) >= 3 && a[len(a)-2].Text == "->" && a[len(a)-1].Text == "true" {
				p.add("java-tls-trust-all", c.Line, "a host name verifier that returns true")
			}
		}
	}
	t := f.Toks
	for i := 0; i+2 < len(t); i++ {
		// NoopHostnameVerifier.INSTANCE, ALLOW_ALL_HOSTNAME_VERIFIER, TrustAllStrategy.INSTANCE
		if t[i].Kind == srcan.Ident && (t[i].Text == "ALLOW_ALL_HOSTNAME_VERIFIER" || (t[i].Text == "NoopHostnameVerifier" || t[i].Text == "TrustAllStrategy") && t[i+1].Text == "." && t[i+2].Text == "INSTANCE") {
			p.add("java-tls-trust-all", t[i].Line, "%s: any certificate or host name is accepted", t[i].Text)
		}
		// void checkServerTrusted(...) { } and boolean verify(String h, SSLSession s) { return true; }
		if t[i].Kind == srcan.Ident && (t[i].Text == "checkServerTrusted" || t[i].Text == "verify") && t[i+1].Text == "(" && i > 0 && t[i-1].Kind == srcan.Ident {
			close := i + 1
			for depth := 0; close < len(t); close++ {
				if t[close].Text == "(" {
					depth++
				} else if t[close].Text == ")" {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			params := srcan.Text(t[i+2 : close])
			j := close + 1
			for j < len(t) && t[j].Text != "{" && t[j].Text != ";" {
				j++ // throws ...
			}
			if j+1 >= len(t) || t[j].Text != "{" {
				continue
			}
			switch {
			case t[i].Text == "checkServerTrusted" && t[j+1].Text == "}":
				p.add("java-tls-trust-all", t[i].Line, "checkServerTrusted() accepts every certificate")
			case t[i].Text == "verify" && strings.Contains(params, "SSLSession") && j+3 < len(t) && t[j+1].Text == "return" && t[j+2].Text == "true" && t[j+4].Text == "}":
				p.add("java-tls-trust-all", t[i].Line, "HostnameVerifier.verify() returns true for every host")
			}
		}
	}
	// secret = Math.random() / secret = new Random().nextInt()
	for name, expr := range p.assign {
		if !polySecretName.MatchString(name) {
			continue
		}
		s := srcan.Text(expr)
		if strings.Contains(s, "Math.random(") || strings.Contains(s, "new Random(") || strings.Contains(s, "ThreadLocalRandom.current(") {
			if len(expr) > 0 {
				p.add("java-insecure-random", expr[0].Line, "%s made with a non-cryptographic random generator", name)
			}
		}
	}
	return p.out
}
