package misuse

import "go/ast"

var ivCalls = map[string]bool{"NewCBCEncrypter": true, "NewCTR": true, "NewOFB": true, "NewCFBEncrypter": true}

// keyArg gives the key argument position of key-taking constructors.
var keyArg = map[string]map[string]int{
	"crypto/aes":                           {"NewCipher": 0},
	"crypto/des":                           {"NewCipher": 0, "NewTripleDESCipher": 0},
	"crypto/rc4":                           {"NewCipher": 0},
	"crypto/hmac":                          {"New": 1},
	"golang.org/x/crypto/chacha20poly1305": {"New": 0, "NewX": 0},
}

var blockConstructors = map[string]map[string]bool{
	"crypto/aes":                   {"NewCipher": true},
	"crypto/des":                   {"NewCipher": true, "NewTripleDESCipher": true},
	"golang.org/x/crypto/blowfish": {"NewCipher": true},
	"golang.org/x/crypto/twofish":  {"NewCipher": true},
}

func pbkdf2Minimum(hash ast.Expr) int64 {
	if sel, ok := hash.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			switch id.Name {
			case "sha1":
				return 1_300_000
			case "sha512":
				return 210_000
			}
		}
	}
	return 600_000
}

func (s *scope) rules(body *ast.BlockStmt) {
	var loopVars []string
	var walk func(n ast.Node)
	walk = func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ForStmt:
				if x.Init != nil {
					walk(x.Init)
				}
				vars := 0
				if as, ok := x.Init.(*ast.AssignStmt); ok {
					for _, l := range as.Lhs {
						if id, ok := l.(*ast.Ident); ok {
							loopVars, vars = append(loopVars, id.Name), vars+1
						}
					}
				}
				walk(x.Body)
				loopVars = loopVars[:len(loopVars)-vars]
				return false
			case *ast.RangeStmt:
				vars := 0
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if id, ok := e.(*ast.Ident); ok && id.Name != "_" {
						loopVars, vars = append(loopVars, id.Name), vars+1
					}
				}
				walk(x.Body)
				loopVars = loopVars[:len(loopVars)-vars]
				return false
			case *ast.CallExpr:
				s.call(x, loopVars)
			case *ast.KeyValueExpr:
				s.keyValue(x)
			case *ast.AssignStmt:
				s.assign(x)
			}
			return true
		})
	}
	walk(body)
}

// slicedBy reports whether e is a slice expression whose bounds use one of
// the loop variables, like src[i:i+16].
func slicedBy(e ast.Expr, vars []string) bool {
	se, ok := e.(*ast.SliceExpr)
	if !ok {
		return false
	}
	found := false
	for _, b := range []ast.Expr{se.Low, se.High} {
		if b == nil {
			continue
		}
		ast.Inspect(b, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				for _, v := range vars {
					if id.Name == v {
						found = true
					}
				}
			}
			return !found
		})
	}
	return found
}

func (s *scope) call(c *ast.CallExpr, loopVars []string) {
	f := s.f
	p, name := f.pkgFunc(c)
	recv, meth := f.method(c)

	// AEAD Seal with a fixed nonce.
	if meth == "Seal" && len(c.Args) == 4 && s.static(c.Args[1], 0) {
		f.report("go-static-nonce", c, "the nonce never changes between messages")
	}
	if p == "crypto/cipher" && ivCalls[name] && len(c.Args) == 2 && s.static(c.Args[1], 0) {
		f.report("go-static-iv", c, name+" with a fixed IV")
	}
	if pos, ok := keyArg[p][name]; ok && len(c.Args) > pos && s.static(c.Args[pos], 0) {
		f.report("go-hardcoded-key", c, "the key is a constant in the source")
	}
	if isMathRand(p) && name == "Read" && len(c.Args) == 1 {
		if id := root(c.Args[0]); id != nil && secretName(id.Name) {
			f.report("go-math-rand-secret", c, id.Name+" is filled from math/rand")
		}
	}
	switch {
	case p == "golang.org/x/crypto/pbkdf2" && name == "Key" && len(c.Args) == 5:
		s.pbkdf2(c, c.Args[1], c.Args[2], c.Args[4])
	case p == "crypto/pbkdf2" && name == "Key" && len(c.Args) == 5:
		s.pbkdf2(c, c.Args[2], c.Args[3], c.Args[0])
	case p == "golang.org/x/crypto/scrypt" && name == "Key" && len(c.Args) == 6:
		if n, ok := s.intValue(c.Args[2], 0); ok && n < 1<<15 {
			f.report("go-weak-kdf", c, "scrypt N is below 2^15")
		}
		if s.static(c.Args[1], 0) {
			f.report("go-static-salt", c, "")
		}
	case p == "golang.org/x/crypto/argon2" && (name == "IDKey" || name == "Key") && len(c.Args) == 6:
		if m, ok := s.intValue(c.Args[3], 0); ok && m < 19*1024 {
			f.report("go-weak-kdf", c, "Argon2 memory is below 19 MiB")
		}
		if s.static(c.Args[1], 0) {
			f.report("go-static-salt", c, "")
		}
	case (p == "crypto/sha256" || p == "crypto/sha512" || p == "crypto/sha1" || p == "crypto/md5") && (name == "Sum256" || name == "Sum512" || name == "Sum" || name == "Sum224" || name == "Sum384") && len(c.Args) == 1:
		arg := c.Args[0]
		if conv, ok := arg.(*ast.CallExpr); ok && len(conv.Args) == 1 {
			if _, isArr := conv.Fun.(*ast.ArrayType); isArr {
				arg = conv.Args[0]
			}
		}
		if id := root(arg); id != nil && passwordName(id.Name) {
			f.report("go-weak-kdf", c, "a single fast hash of a password")
		}
	}
	// ECB: the raw block cipher applied block by block in a loop, with both
	// buffers advancing with the loop (key wrap and DRBG building blocks
	// reuse one buffer and are not ECB encryption of a message).
	if len(loopVars) > 0 && recv != nil && (meth == "Encrypt" || meth == "Decrypt") && len(c.Args) == 2 &&
		slicedBy(c.Args[0], loopVars) && slicedBy(c.Args[1], loopVars) {
		if o, ok := s.origins[recv.Name].(*ast.CallExpr); ok {
			if op, on := f.pkgFunc(o); blockConstructors[op][on] {
				f.report("go-ecb-mode", c, "")
			}
		}
	}
}

func (s *scope) pbkdf2(c *ast.CallExpr, salt, iter, hash ast.Expr) {
	if n, ok := s.intValue(iter, 0); ok {
		if min := pbkdf2Minimum(hash); n < min {
			s.f.report("go-weak-kdf", c, "PBKDF2 with fewer iterations than recommended")
		}
	}
	if s.static(salt, 0) {
		s.f.report("go-static-salt", c, "")
	}
}

func isTrue(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "true"
}

func (s *scope) oldVersion(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || s.f.imports[id.Name] != "crypto/tls" {
		return false
	}
	switch sel.Sel.Name {
	case "VersionTLS10", "VersionTLS11", "VersionSSL30":
		return true
	}
	return false
}

func (s *scope) keyValue(kv *ast.KeyValueExpr) {
	k, ok := kv.Key.(*ast.Ident)
	if !ok {
		return
	}
	switch {
	case k.Name == "InsecureSkipVerify" && isTrue(kv.Value):
		s.f.report("go-tls-insecure", kv, "")
	case k.Name == "MinVersion" && s.oldVersion(kv.Value):
		s.f.report("go-tls-old-version", kv, "")
	}
}

// containsMathRand reports whether an expression calls math/rand.
func (s *scope) containsMathRand(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if p, _ := s.f.pkgFunc(c); isMathRand(p) {
				found = true
			}
		}
		return !found
	})
	return found
}

func (s *scope) assign(a *ast.AssignStmt) {
	for i, l := range a.Lhs {
		if sel, ok := l.(*ast.SelectorExpr); ok && i < len(a.Rhs) {
			switch {
			case sel.Sel.Name == "InsecureSkipVerify" && isTrue(a.Rhs[i]):
				s.f.report("go-tls-insecure", a, "")
			case sel.Sel.Name == "MinVersion" && s.oldVersion(a.Rhs[i]):
				s.f.report("go-tls-old-version", a, "")
			}
		}
		id := root(l)
		if id == nil || !secretName(id.Name) {
			continue
		}
		rhs := a.Rhs[0]
		if len(a.Rhs) == len(a.Lhs) {
			rhs = a.Rhs[i]
		}
		if s.containsMathRand(rhs) {
			s.f.report("go-math-rand-secret", a, id.Name+" comes from math/rand")
		}
	}
}
