// SPDX-License-Identifier: FSL-1.1-ALv2

package fix

import (
	"errors"
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

func TestRules(t *testing.T) {
	for _, c := range []struct{ path, before, want string }{
		{"nginx.conf", "server {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"},
		{"nginx.conf", "server {\n  ssl_conf_command Groups X25519:prime256v1;\n}\n", "ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;"},
		{"nginx.conf", "server {\n  ssl_ecdh_curve\n     X25519:prime256v1;\n}\n", "ssl_ecdh_curve\n     X25519MLKEM768:X25519:prime256v1;"},
		{"nginx.conf", "server {\n  ssl_ecdh_curve X25519Kyber768Draft00:X25519;\n}\n", "ssl_ecdh_curve X25519MLKEM768:X25519Kyber768Draft00:X25519;"},
		{"openssl.cnf", "[system_default_sect]\nGroups = X25519:P-256\n", "Groups = X25519MLKEM768:X25519:P-256\n"},
		{"nginx.conf", "http {\n  ssl_ecdh_curve secp384r1;\n  server { ssl_ecdh_curve prime256v1; }\n}\n", "ssl_ecdh_curve X25519MLKEM768:prime256v1;"},
		{"ssl.conf", "SSLOpenSSLConfCmd Groups X25519,secp384r1\n", "Groups X25519MLKEM768,X25519,secp384r1"},
		{"haproxy.cfg", "global\n  ssl-default-bind-curves X25519:P-256\n", "ssl-default-bind-curves X25519MLKEM768:X25519:P-256"},
		{"haproxy.cfg", "frontend f\n  bind :443 ssl crt /s.pem curves P-384 alpn h2\n", "curves X25519MLKEM768:P-384 alpn h2"},
		{"envoy.yaml", "tls_params:\n  ecdh_curves: [X25519, P-256]\n", "ecdh_curves: [X25519MLKEM768, X25519, P-256]"},
		{"envoy.yaml", "tls_params:\n  ecdh_curves:\n  - X25519\n  - P-256\n", "ecdh_curves:\n  - X25519MLKEM768\n  - X25519\n"},
		{"Caddyfile", "a.example {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n", "curves x25519mlkem768 x25519 secp256r1"},
		{"cm.yaml", "data:\n  ssl-ecdh-curve: \"X25519:prime256v1\"\n", `ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1"`},
		{"sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256"},
		{"sshd_config", "Port 22\nKexAlgorithms -mlkem768x25519-sha256,diffie-hellman-group1-sha1\n", "KexAlgorithms -diffie-hellman-group1-sha1"},
		{"sshd_config", "Port 22\nKexAlgorithms -mlkem768x25519-sha256\nX11Forwarding no\n", "Port 22\nX11Forwarding no\n"},
		{"go.mod", "module x\n\ngo 1.22.3\n\nrequire golang.org/x/net v0.30.0\n", "go 1.24\n"},
		{"go.mod", "module x\n\ngo 1.21\n\ntoolchain go1.22.1\n", "toolchain go1.24.0"},
		{"pom.xml", "<properties><bc.version>1.78.1</bc.version></properties>\n<artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version>\n<artifactId>bcpkix-jdk18on</artifactId><version>${bc.version}</version>", "<bc.version>1.79</bc.version>"},
		{"pom.xml", "<artifactId>bcprov-jdk15on</artifactId><version>1.70</version>", "<artifactId>bcprov-jdk18on</artifactId><version>1.79</version>"},
		{"build.gradle", "implementation 'org.bouncycastle:bcprov-jdk15on:1.68'\n", "org.bouncycastle:bcprov-jdk18on:1.79"},
		{"requirements.txt", "requests==2.32.0\ncryptography==46.0.3\n", "cryptography==47.0.0\n"},
		{"requirements.txt", "cryptography~=46.0\n", "cryptography~=47.0\n"},
		{"pyproject.toml", "[tool.poetry.dependencies]\ncryptography = \"^45.0.2\"\n", "cryptography = \"^47.0.0\""},
		{"package.json", "{\n  \"engines\": {\n    \"node\": \">=18\"\n  }\n}\n", "\"node\": \">=22.20.0\""},
		{"package.json", "{\"engines\": {\"node\": \"^24.1.0\"}}", "\"node\": \"^24.5.0\""},
		{".nvmrc", "v20.11.1\n", "v22.20.0\n"},
		{".node-version", "23.6.0\n", "24.5.0\n"},
		{"tls2.go", "package x\n\nimport \"crypto/tls\"\n\nfunc cfg() *tls.Config {\n\tc := &tls.Config{}\n\tc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}\n\treturn c\n}\n", "c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}"},
		{"tls.go", "package x\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{\n\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n}\n", "[]tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}"},
	} {
		e, err := Rules(c.path, []byte(c.before))
		if err != nil {
			t.Errorf("%s %q: %v", c.path, c.before, err)
			continue
		}
		if !strings.Contains(string(e.After), c.want) {
			t.Errorf("%s: want %q in\n%s", c.path, c.want, e.After)
		}
		if e.Summary == "" || e.Rule == "" {
			t.Errorf("%s: no summary or rule: %+v", c.path, e)
		}
		// The finding is gone, and running the rules again changes nothing.
		if f := scan.Detect(c.path, e.After, scan.Options{}); f != nil && f.Format != scan.FormatCode && f.Risk != algo.RiskNone {
			t.Errorf("%s: still reported after the fix: %s", c.path, f.Detail)
		}
		if _, err := Rules(c.path, e.After); !errors.Is(err, ErrNoRule) {
			t.Errorf("%s: not idempotent: %v", c.path, err)
		}
	}
}

func TestRulesLeaveOtherFilesAlone(t *testing.T) {
	for _, c := range []struct{ path, src string }{
		{"nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;\n"},
		{"nginx.conf", "server { listen 443 ssl; }\n"},
		{"go.mod", "module x\n\ngo 1.25\n"},
		{"main.go", "package main\n\nimport \"crypto/rsa\"\n\nvar _ = rsa.GenerateKey\n"}, // code: a model's job
		{"README.md", "ssl_ecdh_curve X25519;\n"},
		{"requirements.txt", "cryptography>=42,<47\n"},                // a range: a person decides
		{"package.json", "{\"engines\": {\"node\": \"^20 || ^22\"}}"}, // alternatives: a person decides
		{"requirements.txt", "cryptography>=42\n"},
	} {
		if _, err := Rules(c.path, []byte(c.src)); !errors.Is(err, ErrNoRule) {
			t.Errorf("%s %q: %v", c.path, c.src, err)
		}
	}
}

// A list in quotes gets the new group inside the quotes: outside them the
// server would refuse the setting.
func TestRulesQuotedLists(t *testing.T) {
	for _, c := range []struct{ path, before, want string }{
		{"nginx.conf", "server {\n  ssl_ecdh_curve \"prime256v1:secp384r1\";\n}\n", `ssl_ecdh_curve "X25519MLKEM768:prime256v1:secp384r1";`},
		{"nginx.conf", "server {\n  ssl_ecdh_curve 'X25519:prime256v1';\n}\n", `ssl_ecdh_curve 'X25519MLKEM768:X25519:prime256v1';`},
		{"sshd_config", "KexAlgorithms \"curve25519-sha256,ecdh-sha2-nistp256\"\n", `KexAlgorithms "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256"`},
		{"haproxy.cfg", "global\n  ssl-default-bind-curves 'X25519:P-256'\n", `ssl-default-bind-curves 'X25519MLKEM768:X25519:P-256'`},
		{"Caddyfile", "x {\n tls {\n  curves \"x25519\" secp256r1\n }\n}\n", `curves x25519mlkem768 "x25519" secp256r1`},
	} {
		e, err := Rules(c.path, []byte(c.before))
		if err != nil {
			t.Errorf("%s: %v", c.before, err)
			continue
		}
		if !strings.Contains(string(e.After), c.want) {
			t.Errorf("%s:\n%s\nwant %s", c.path, e.After, c.want)
		}
	}
}

// Bouncy Castle's -jdk15to18 artifacts are found and raised (1.79 is
// published under that name too), and modules are raised to the newest
// version the file already has, so they do not end up mixed.
func TestRulesBouncyCastleVariants(t *testing.T) {
	for _, c := range []struct {
		path, before string
		want, not    []string
	}{
		{"build.gradle", "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk15to18:1.70'\n}\n",
			[]string{"org.bouncycastle:bcprov-jdk15to18:1.79"}, nil},
		{"pom.xml", "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15to18</artifactId><version>1.68</version></dependency></dependencies></project>\n",
			[]string{"<artifactId>bcprov-jdk15to18</artifactId><version>1.79</version>"}, nil},
		{"build.gradle", "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n  implementation 'org.bouncycastle:bcpkix-jdk18on:1.80'\n}\n",
			[]string{"bcprov-jdk18on:1.80", "bcpkix-jdk18on:1.80"}, []string{"1.79", "1.78"}},
		{"pom.xml", "<project><dependencies><dependency><artifactId>bcprov-jdk18on</artifactId><version>1.80</version></dependency><dependency><artifactId>bcpkix-jdk15on</artifactId><version>1.70</version></dependency></dependencies></project>\n",
			[]string{"<artifactId>bcpkix-jdk18on</artifactId><version>1.80</version>"}, []string{"1.79", "1.70"}},
	} {
		if f := scan.Detect(c.path, []byte(c.before), scan.Options{}); f == nil {
			t.Errorf("%s: not detected:\n%s", c.path, c.before)
			continue
		}
		e, err := Rules(c.path, []byte(c.before))
		if err != nil {
			t.Errorf("%s: %v", c.before, err)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(string(e.After), w) {
				t.Errorf("%s: lacks %q:\n%s", c.path, w, e.After)
			}
		}
		for _, n := range c.not {
			if strings.Contains(string(e.After), n) {
				t.Errorf("%s: still has %q:\n%s", c.path, n, e.After)
			}
		}
	}
}
