// SPDX-License-Identifier: FSL-1.1-ALv2

package scan

import (
	"strings"
	"testing"

	"github.com/miteshpant/rewrap/pkg/algo"
)

func TestServerConfigAndManifests(t *testing.T) {
	for _, c := range []struct {
		name, src string
		format    string // "" = must not be reported
		line      int
		want      string // in the algorithms or detail
	}{
		// TLS server configurations that leave out post-quantum groups.
		{"nginx.conf", "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519:prime256v1:secp384r1;\n}\n", FormatTLSConfig, 3, "ECDH-P256"},
		{"sites-enabled/app", "  ssl_ecdh_curve prime256v1;\n", FormatTLSConfig, 1, "ECDH-P256"},
		{"ssl.conf", "SSLEngine on\nSSLOpenSSLConfCmd Groups X25519:secp384r1\n", FormatTLSConfig, 2, "X25519"},
		{"haproxy.cfg", "global\n  ssl-default-bind-curves X25519:P-256\n", FormatTLSConfig, 2, "X25519"},
		{"haproxy.cfg", "frontend f\n  bind :443 ssl crt /etc/s.pem curves P-384\n", FormatTLSConfig, 2, "ECDH-P384"},
		{"envoy.yaml", "tls_params:\n  ecdh_curves: [X25519, P-256]\n", FormatTLSConfig, 2, "ECDH-P256"},
		{"envoy.yaml", "tls_params:\n  ecdh_curves:\n  - X25519\n  - P-256\nother: 1\n", FormatTLSConfig, 2, "X25519"},
		{"Caddyfile", "example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n", FormatTLSConfig, 3, "ECDH-P256"},
		{"ingress-nginx-controller.yaml", "data:\n  ssl-ecdh-curve: \"X25519:prime256v1\"\n", FormatTLSConfig, 2, "X25519"},
		// SSH.
		{"sshd_config", "Port 22\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", FormatSSHConfig, 2, "curve25519-sha256"},
		{"sshd_config", "KexAlgorithms=diffie-hellman-group14-sha256\n", FormatSSHConfig, 1, "group14"},
		{"sshd_config.d/10-kex.conf", "KexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n", FormatSSHConfig, 1, "removes the post-quantum methods"},
		// Dependencies.
		{"go.mod", "module x\n\ngo 1.22\n", FormatManifest, 3, "X25519 (Go 1.22"},
		{"go.mod", "module x\n\ngo 1.23.4\n", FormatManifest, 3, "Kyber768Draft00"},
		{"pom.xml", "<project><properties><bc.version>1.78.1</bc.version></properties><dependencies><dependency><groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>${bc.version}</version></dependency></dependencies></project>", FormatManifest, 3, "Bouncy Castle before 1.79"},
		{"build.gradle.kts", "dependencies {\n  implementation(\"org.bouncycastle:bcpkix-jdk18on:1.77\")\n}\n", FormatManifest, 2, "bcpkix-jdk18on 1.77"},

		// Must not be reported.
		{"nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n", "", 0, ""},
		{"nginx.conf", "server { listen 443 ssl; }\n", "", 0, ""},                    // no list: the library's default
		{"nginx.conf", "ssl_ecdh_curve auto;\n", "", 0, ""},                          // "auto" is the default too
		{"nginx.conf", "# ssl_ecdh_curve X25519:prime256v1;\n", "", 0, ""},           // commented out
		{"README.md", "Set:\n\nssl_ecdh_curve X25519:prime256v1;\n", "", 0, ""},      // documentation
		{"sshd_config", "KexAlgorithms +diffie-hellman-group14-sha256\n", "", 0, ""}, // added to the defaults
		{"sshd_config", "KexAlgorithms ^mlkem768x25519-sha256\n", "", 0, ""},
		{"sshd_config", "KexAlgorithms -diffie-hellman-group1-sha1\n", "", 0, ""}, // takes out a classical one only
		{"sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", "", 0, ""},
		{"envoy.yaml", "ecdh_curves:\n- X25519MLKEM768\n- X25519\n", "", 0, ""},
		{"go.mod", "module x\n\ngo 1.24\n", "", 0, ""},
		{"go.mod", "module x\n\ngo 1.21\n\ngodebug tlsmlkem=1\n", "", 0, ""}, // turned on explicitly
		{"pom.xml", "<artifactId>bcprov-jdk18on</artifactId><version>1.80</version>", "", 0, ""},
		{"pom.xml", "<artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version>", "", 0, ""}, // set in a parent: not known here
		{"notes.conf", "curves x25519\n", "", 0, ""},                                                      // Caddy's word, not in a Caddyfile
	} {
		f := Detect(c.name, []byte(c.src), Options{})
		if c.format == "" {
			// A post-quantum setting is reported at risk none (TR-8).
			if f != nil && (f.Risk != algo.RiskNone || f.QuantumVulnerable) {
				t.Errorf("%s %q: reported %s %+v", c.name, c.src, f.Format, f.Algorithms)
			}
			continue
		}
		if f == nil || f.Format != c.format || f.Line != c.line {
			t.Errorf("%s %q: got %+v, want %s at line %d", c.name, c.src, f, c.format, c.line)
			continue
		}
		var all []string
		for _, a := range f.Algorithms {
			all = append(all, a.Name)
		}
		if blob := strings.Join(all, " ") + " " + f.Detail; !strings.Contains(blob, c.want) {
			t.Errorf("%s: %q not in %s", c.name, c.want, blob)
		}
		if f.Advice == "" {
			t.Errorf("%s: no advice", c.name)
		}
	}
}

// Adversarial: binary data and huge, hostile inputs do not slow or break
// the detectors.
func TestServerConfigHostile(t *testing.T) {
	if f := Detect("nginx.conf", []byte("ssl_ecdh_curve X25519;\x00\x01"), Options{}); f != nil && f.Format == FormatTLSConfig {
		t.Error("binary file read as a configuration")
	}
	big := strings.Repeat("ssl_ecdh_curve "+strings.Repeat("X25519:", 5000)+"P-256;\n", 50)
	if f := Detect("nginx.conf", []byte(big), Options{}); f == nil || f.Format != FormatTLSConfig || len(f.Detail) > 200_000 {
		t.Errorf("long lists: %v", f != nil)
	}
	if f := Detect("envoy.yaml", []byte("ecdh_curves:\n"), Options{}); f != nil {
		t.Error("an empty list reported")
	}
}

// crypto/tls defaults follow the go line, not the toolchain.
func TestGoModDefaults(t *testing.T) {
	for _, c := range []struct {
		src, want string
	}{
		{"module x\n\ngo 1.21\n\ntoolchain go1.25.1\n", "built with go1.25"},
		{"module x\n\ngo 1.25\n\ngodebug (\n\ttlsmlkem=0\n)\n", "tlsmlkem=0"},
		{"module x\n\ngo 1.24\n\ngodebug tlsmlkem=0\n", "tlsmlkem=0"},
		{"module x\n\ngo 1.23\n", "Kyber draft"},
	} {
		f := Detect("go.mod", []byte(c.src), Options{})
		if f == nil || !strings.Contains(f.Detail, c.want) {
			t.Errorf("%q: want %q, got %+v", c.src, c.want, f)
		}
	}
	if f := Detect("go.mod", []byte("module x\n\ngo 1.25\n\n// godebug tlsmlkem=0\n"), Options{}); f != nil {
		t.Errorf("a comment counted: %s", f.Detail)
	}
}

func TestNginxInlineDirectives(t *testing.T) {
	src := "http {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  server { listen 443 ssl; ssl_ecdh_curve prime256v1; }\n}\n"
	f := Detect("nginx.conf", []byte(src), Options{})
	if f == nil || f.Format != FormatTLSConfig || f.Line != 3 {
		t.Fatalf("inline directive after { and ;: %+v", f)
	}
}

func TestGoCurvePreferences(t *testing.T) {
	classical := "package x\n\nimport \"crypto/tls\"\n\nvar C = &tls.Config{\n\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n}\n"
	f := Detect("srv.go", []byte(classical), Options{})
	if f == nil || f.Format != FormatCode || f.Line != 6 || !f.QuantumVulnerable || !strings.Contains(f.Detail, "CurvePreferences") {
		t.Fatalf("classical CurvePreferences: %+v", f)
	}
	for _, ok := range []string{
		strings.Replace(classical, "tls.X25519, ", "tls.X25519MLKEM768, tls.X25519, ", 1),           // hybrid first, fallbacks kept
		"package x\n\nimport \"crypto/tls\"\n\nvar C = &tls.Config{MinVersion: tls.VersionTLS13}\n", // the default
	} {
		if f := Detect("srv.go", []byte(ok), Options{}); f != nil {
			t.Errorf("reported: %s\n%s", f.Detail, ok)
		}
	}
}

func TestPythonAndNodeManifests(t *testing.T) {
	for _, c := range []struct {
		name, src string
		report    bool
		version   string // the pin's Version
		norule    bool
	}{
		{"requirements.txt", "requests==2.32.0\ncryptography==46.0.3\n", true, "==46.0.3", false},
		{"requirements-dev.txt", "cryptography~=46.0 ; python_version > '3.9'\n", true, "~=46.0", false},
		{"requirements.txt", "cryptography[ssh]>=42,<47\n", true, "<47", true},
		{"requirements.txt", "cryptography>=42\n", false, "", false},
		{"requirements.txt", "cryptography==47.0.0\n", false, "", false},
		{"requirements.txt", "# cryptography==46.0.3\ncryptographyx==1\n", false, "", false},
		{"pyproject.toml", "[project]\ndependencies = [\n  \"cryptography==45.0.7\",\n  \"httpx\",\n]\n", true, "==45.0.7", false},
		{"pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.11\"\ncryptography = \"^46.0\"\n", true, "^46.0", false},
		{"Pipfile", "[packages]\ncryptography = {version = \"==46.0.1\", extras = [\"ssh\"]}\n", true, "==46.0.1", false},
		{"package.json", "{\n  \"name\": \"svc\",\n  \"engines\": {\n    \"node\": \">=18\"\n  }\n}\n", true, ">=18", false},
		{"package.json", "{\"engines\": {\"npm\": \">=9\", \"node\": \"^22.11.0\"}}", true, "^22.11.0", false},
		{"package.json", "{\"engines\": {\"node\": \"^20 || ^22\"}}", true, "^20 || ^22", true},
		{"package.json", "{\"engines\": {\"node\": \"23.x\"}}", true, "23.x", true},
		{"package.json", "{\"engines\": {\"node\": \">=22.20.0\"}}", false, "", false},
		{"package.json", "{\"engines\": {\"node\": \">=24.5\"}}", false, "", false},
		{"package.json", "{\"engines\": {\"node\": \">=25\"}}", false, "", false},
		{"package.json", "{\"name\": \"no-engines\"}", false, "", false},
		{".nvmrc", "v20.11.1\n", true, "v20.11.1", false},
		{".nvmrc", "lts/*\n", false, "", false},
		{".node-version", "24.4.0\n", true, "24.4.0", false},
	} {
		f := Detect(c.name, []byte(c.src), Options{})
		if (f != nil) != c.report {
			t.Errorf("%s %q: reported %v", c.name, c.src, f)
			continue
		}
		if !c.report {
			continue
		}
		if f.Format != FormatManifest || f.Risk > algo.RiskMedium || !f.QuantumVulnerable {
			t.Errorf("%s: %+v", c.name, f)
		}
		pins := OldVersions(c.name, []byte(c.src))
		if len(pins) != 1 || pins[0].Version != c.version || pins[0].NoRule != c.norule {
			t.Errorf("%s %q: pins %+v", c.name, c.src, pins)
		}
	}
}

// A dependency setting is medium at most, even under the long-secrecy
// rule that raises quantum-vulnerable data to critical.
func TestManifestRiskCapped(t *testing.T) {
	for name, src := range map[string]string{
		"go.mod": "module x\n\ngo 1.21\n", "pom.xml": "<artifactId>bcprov-jdk18on</artifactId><version>1.78</version>",
		"requirements.txt": "cryptography==46.0.3\n", "package.json": "{\"engines\":{\"node\":\">=18\"}}",
	} {
		f := Detect(name, []byte(src), Options{SecrecyYears: 25})
		if f == nil || f.Risk != algo.RiskMedium {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if f := Detect("nginx.conf", []byte("ssl_ecdh_curve X25519;\n"), Options{SecrecyYears: 25}); f == nil || f.Risk != algo.RiskCritical {
		t.Errorf("recorded TLS traffic is still raised: %+v", f)
	}
}

// SCF-13: nginx ssl_conf_command Groups, OpenSSL's Groups =, a directive
// over several lines; the pre-standard Kyber draft is not classical; and a
// program that writes a configuration is not one.
func TestServerConfigForms(t *testing.T) {
	for name, src := range map[string]string{
		"confcmd.conf":   "server {\n  ssl_conf_command Groups X25519:prime256v1;\n}\n",
		"openssl.cnf":    "[system_default_sect]\nGroups = X25519:P-256\n",
		"multiline.conf": "server {\n  ssl_ecdh_curve\n     X25519:prime256v1;\n}\n",
	} {
		f := Detect(name, []byte(src), Options{SecrecyYears: 10})
		if f == nil || f.Format != FormatTLSConfig || !hasAlgo(f, "X25519") || !f.QuantumVulnerable || f.Line != 2 {
			t.Errorf("%s: %+v", name, f)
		}
		if ks := KexSettings(name, []byte(src)); len(ks) != 1 || src[ks[0].Start:ks[0].End] != map[string]string{"confcmd.conf": "X25519:prime256v1", "openssl.cnf": "X25519:P-256", "multiline.conf": "X25519:prime256v1"}[name] {
			t.Errorf("%s: setting %+v", name, ks)
		}
	}
	for name, src := range map[string]string{
		"ok.conf":      "server {\n  ssl_conf_command Groups X25519MLKEM768:X25519;\n}\n",
		"ok.cnf":       "[s]\nGroups = X25519MLKEM768:X25519\n",
		"settings.ini": "[users]\nGroups = admins:staff\n", // not OpenSSL's file
		"gen_conf.py":  "CONF = \"\"\"\nKexAlgorithms curve25519-sha256\n\"\"\"\n",
		"gen.js":       "const c = `\nssl_ecdh_curve X25519;\n`;\n",
	} {
		f := detectServerConfig(name, []byte(src), Options{})
		if strings.HasPrefix(name, "ok.") {
			// TR-8: a post-quantum setting is cryptography, at risk none.
			if f == nil || f.Risk != algo.RiskNone || f.QuantumVulnerable || !strings.Contains(f.Detail, "X25519MLKEM768") {
				t.Errorf("%s: %+v", name, f)
			}
			continue
		}
		if f != nil {
			t.Errorf("%s: %+v", name, f)
		}
	}
	f := Detect("kyber.conf", []byte("server {\n  ssl_ecdh_curve X25519Kyber768Draft00:X25519;\n}\n"), Options{SecrecyYears: 10})
	if f == nil || f.Risk != algo.RiskMedium || f.QuantumVulnerable || hasAlgo(f, "X25519,") || len(f.Algorithms) != 1 || !strings.Contains(f.Detail, "pre-standard Kyber") {
		t.Errorf("Kyber draft: %+v", f)
	}
}

// SCF-20: Bouncy Castle's -jdk15to18 artifacts, and a go.mod whose
// godebug default=go1.21 keeps classical key exchange whatever its go line.
func TestManifestForms(t *testing.T) {
	f := Detect("build.gradle", []byte(`dependencies { implementation "org.bouncycastle:bcprov-jdk15to18:1.70" }`), Options{})
	if f == nil || f.Format != FormatManifest || !strings.Contains(f.Detail, "bcprov-jdk15to18 1.70") {
		t.Errorf("gradle jdk15to18: %+v", f)
	}
	f = Detect("pom.xml", []byte(`<artifactId>bcprov-jdk15to18</artifactId><version>1.78</version>`), Options{})
	if f == nil || f.Format != FormatManifest {
		t.Errorf("maven jdk15to18: %+v", f)
	}
	gomod := "module x\n\ngo 1.25\n\ngodebug (\n\tdefault=go1.21\n)\n"
	f = Detect("go.mod", []byte(gomod), Options{})
	if f == nil || f.Line != 6 || !strings.Contains(f.Detail, "default=go1.21") || !f.QuantumVulnerable || f.Risk != algo.RiskMedium {
		t.Errorf("godebug default=go1.21: %+v", f)
	}
	if f := Detect("go.mod", []byte("module x\n\ngo 1.25\n\ngodebug default=go1.23\n"), Options{}); f == nil || !hasAlgo(f, "Kyber") {
		t.Errorf("godebug default=go1.23: %+v", f)
	}
	for _, ok := range []string{
		"module x\n\ngo 1.25\n\ngodebug default=go1.24\n",
		"module x\n\ngo 1.25\n\ngodebug (\n\tdefault=go1.21\n\ttlsmlkem=1\n)\n",
		"module x\n\ngo 1.25\n// godebug default=go1.21\n",
	} {
		if f := Detect("go.mod", []byte(ok), Options{}); f != nil {
			t.Errorf("%q: %+v", ok, f)
		}
	}
}
