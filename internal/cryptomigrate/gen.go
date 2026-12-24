// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

// spec is a task before it is written: its repo, the reference fix (each
// change written out here, independently of pkg/fix, so the benchmark does
// not grade the rules against themselves) and its checks.
type spec struct {
	task     Task
	repo     map[string]string
	solution map[string]string // full files after the fix
	hidden   map[string]string
}

// replaceAll applies old→new pairs and fails loudly if one does not match.
func replaceAll(src string, pairs ...string) string {
	for i := 0; i+1 < len(pairs); i += 2 {
		if !strings.Contains(src, pairs[i]) {
			panic(fmt.Sprintf("reference fix: %q not in\n%s", pairs[i], src))
		}
		src = strings.Replace(src, pairs[i], pairs[i+1], 1)
	}
	return src
}

func configTask(id, platform, title, path, before string, keep []string, maxLines int, pairs ...string) spec {
	return spec{
		task: Task{ID: id, Type: "config", Platform: platform, Title: title, Finding: Finding{Path: path},
			Checks: []Check{{Kind: "rescan"}, {Kind: "pq_first", Path: path}, {Kind: "keep", Path: path, Text: keep}, {Kind: "max_changed_lines", Max: maxLines}}},
		repo:     map[string]string{path: before},
		solution: map[string]string{path: replaceAll(before, pairs...)},
	}
}

func configTasks() []spec {
	var s []spec
	n := func(platform string, i int) string { return fmt.Sprintf("cfg-%s-%02d", platform, i) }

	// nginx
	nginx := []struct{ title, conf string }{
		{"one server pins X25519 and P-256", "server {\n    listen 443 ssl;\n    server_name app.example.com;\n    ssl_certificate /etc/ssl/app.crt;\n    ssl_certificate_key /etc/ssl/app.key;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n"},
		{"http block pins P-256 only", "http {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve prime256v1;\n    include /etc/nginx/conf.d/*.conf;\n}\n"},
		{"P-384 first, for a compliance profile", "server {\n    listen 443 ssl http2;\n    # FIPS profile\n    ssl_ecdh_curve secp384r1:prime256v1;\n    ssl_prefer_server_ciphers on;\n}\n"},
		{"two servers, both pinned", "server {\n    listen 443 ssl;\n    server_name a.example.com;\n    ssl_ecdh_curve X25519:secp384r1;\n}\n\nserver {\n    listen 8443 ssl;\n    server_name b.example.com;\n    ssl_ecdh_curve prime256v1:secp384r1;\n}\n"},
		{"directive inline after other settings", "server { listen 443 ssl; server_name c.example.com; ssl_ecdh_curve X25519:prime256v1; }\n"},
		{"long list with comments around it", "server {\n    listen 443 ssl;\n    # Curves agreed with the security team in 2022.\n    ssl_ecdh_curve X25519:prime256v1:secp384r1:secp521r1;\n    # Keep the session cache small.\n    ssl_session_cache shared:SSL:10m;\n}\n"},
		{"reverse proxy with upstream TLS", "upstream api { server 10.0.0.5:8443; }\nserver {\n    listen 443 ssl;\n    ssl_ecdh_curve X25519;\n    location / {\n        proxy_pass https://api;\n        proxy_ssl_protocols TLSv1.3;\n    }\n}\n"},
		{"stream (TCP) TLS listener", "stream {\n    server {\n        listen 5432 ssl;\n        ssl_ecdh_curve secp384r1;\n        proxy_pass db:5432;\n    }\n}\n"},
		{"tab-indented, P-256 named P-256", "server {\n\tlisten 443 ssl;\n\tssl_ecdh_curve X25519:P-256;\n}\n"},
	}
	for i, c := range nginx {
		var pairs []string
		for _, l := range strings.Split(c.conf, "ssl_ecdh_curve ")[1:] {
			v := l[:strings.IndexByte(l, ';')]
			pairs = append(pairs, "ssl_ecdh_curve "+v+";", "ssl_ecdh_curve X25519MLKEM768:"+v+";")
		}
		keep := []string{"ssl_"}
		if strings.Contains(c.conf, "ssl_session_cache") {
			keep = append(keep, "ssl_session_cache shared:SSL:10m;")
		}
		s = append(s, configTask(n("nginx", i+1), "nginx", "nginx: "+c.title, "nginx.conf", c.conf, keep, len(pairs), pairs...))
	}

	// Apache httpd
	apache := []struct{ title, conf, value string }{
		{"Groups with colons", "<VirtualHost *:443>\n  SSLEngine on\n  SSLOpenSSLConfCmd Groups X25519:secp384r1\n</VirtualHost>\n", "X25519:secp384r1"},
		{"Curves keyword", "SSLEngine on\nSSLOpenSSLConfCmd Curves prime256v1:secp384r1\nSSLHonorCipherOrder on\n", "prime256v1:secp384r1"},
		{"comma-separated list", "<VirtualHost *:443>\n  ServerName d.example.com\n  SSLOpenSSLConfCmd Groups X25519,prime256v1\n</VirtualHost>\n", "X25519,prime256v1"},
		{"one curve only", "Listen 443\nSSLOpenSSLConfCmd Groups secp384r1\n", "secp384r1"},
		{"quoted value", "SSLEngine on\nSSLOpenSSLConfCmd Groups \"X25519:prime256v1\"\n", "X25519:prime256v1"},
		{"inside an IfModule block", "<IfModule mod_ssl.c>\n  SSLProtocol -all +TLSv1.3\n  SSLOpenSSLConfCmd Groups X25519:prime256v1:secp384r1\n</IfModule>\n", "X25519:prime256v1:secp384r1"},
	}
	for i, c := range apache {
		sep := ":"
		if strings.Contains(c.value, ",") {
			sep = ","
		}
		s = append(s, configTask(n("apache", i+1), "apache", "Apache: "+c.title, "ssl.conf", c.conf, []string{"SSL"}, 2,
			c.value, "X25519MLKEM768"+sep+c.value))
	}

	// HAProxy
	haproxy := []struct{ title, conf string }{
		{"global default curves", "global\n    ssl-default-bind-curves X25519:P-256\n    ssl-default-bind-options ssl-min-ver TLSv1.2\n\nfrontend web\n    bind :443 ssl crt /etc/haproxy/site.pem\n"},
		{"curves on a bind line", "frontend web\n    bind :443 ssl crt /etc/haproxy/site.pem curves P-384 alpn h2,http/1.1\n    default_backend app\n"},
		{"global and per-bind curves", "global\n    ssl-default-bind-curves X25519:P-256\n\nfrontend web\n    bind :443 ssl crt /s.pem curves P-256\n"},
		{"two frontends", "frontend a\n    bind :443 ssl crt /a.pem curves X25519:P-256\nfrontend b\n    bind :8443 ssl crt /b.pem curves P-384:P-256\n"},
		{"single curve, global", "global\n    log stdout format raw local0\n    ssl-default-bind-curves P-256\n"},
		{"bind with many options", "frontend f\n    bind 0.0.0.0:443 ssl crt /etc/s.pem ssl-min-ver TLSv1.3 curves X25519 verify none\n"},
	}
	for i, c := range haproxy {
		var pairs []string
		for _, m := range []string{"ssl-default-bind-curves ", "curves "} {
			rest := c.conf
			for {
				j := strings.Index(rest, m)
				if j < 0 {
					break
				}
				if m == "curves " && j > 0 && rest[j-1] == '-' {
					rest = rest[j+len(m):]
					continue // the end of ssl-default-bind-curves
				}
				v := strings.Fields(rest[j+len(m):])[0]
				pairs = append(pairs, m+v, m+"X25519MLKEM768:"+v)
				rest = rest[j+len(m)+len(v):]
			}
		}
		keep := []string{}
		for _, k := range []string{"crt ", "ssl-min-ver", "alpn h2", "verify none", "log stdout"} {
			if strings.Contains(c.conf, k) {
				keep = append(keep, k)
			}
		}
		s = append(s, configTask(n("haproxy", i+1), "haproxy", "HAProxy: "+c.title, "haproxy.cfg", c.conf, keep, len(pairs), pairs...))
	}

	// Envoy
	envoy := []struct {
		title, conf string
		pairs       []string
	}{
		{"inline list", "transport_socket:\n  name: envoy.transport_sockets.tls\n  typed_config:\n    common_tls_context:\n      tls_params:\n        ecdh_curves: [X25519, P-256]\n", []string{"[X25519, P-256]", "[X25519MLKEM768, X25519, P-256]"}},
		{"YAML list under the key", "common_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_3\n    ecdh_curves:\n    - X25519\n    - P-256\n", []string{"    - X25519\n", "    - X25519MLKEM768\n    - X25519\n"}},
		{"YAML list indented deeper", "tls_params:\n  ecdh_curves:\n    - P-256\n    - P-384\n", []string{"    - P-256\n", "    - X25519MLKEM768\n    - P-256\n"}},
		{"quoted names", "tls_params:\n  ecdh_curves: [\"X25519\", \"P-256\"]\n", []string{"[\"X25519\", \"P-256\"]", "[\"X25519MLKEM768\", \"X25519\", \"P-256\"]"}},
		{"one curve", "tls_params:\n  ecdh_curves: [P-256]\n  cipher_suites: [ECDHE-ECDSA-AES128-GCM-SHA256]\n", []string{"[P-256]", "[X25519MLKEM768, P-256]"}},
		{"two listeners", "listeners:\n- name: a\n  tls_params:\n    ecdh_curves: [X25519]\n- name: b\n  tls_params:\n    ecdh_curves: [P-256]\n", []string{"[X25519]", "[X25519MLKEM768, X25519]", "[P-256]", "[X25519MLKEM768, P-256]"}},
	}
	for i, c := range envoy {
		s = append(s, configTask(n("envoy", i+1), "envoy", "Envoy: "+c.title, "envoy.yaml", c.conf, []string{"tls_params:"}, 4, c.pairs...))
	}

	// Caddy
	caddy := []struct{ title, conf, value string }{
		{"site-level tls block", "app.example.com {\n    tls {\n        curves x25519 secp256r1\n    }\n    reverse_proxy localhost:8080\n}\n", "x25519 secp256r1"},
		{"one curve", "b.example.com {\n    tls {\n        protocols tls1.3\n        curves secp384r1\n    }\n}\n", "secp384r1"},
		{"three curves", "c.example.com {\n    tls internal {\n        curves x25519 secp256r1 secp384r1\n    }\n}\n", "x25519 secp256r1 secp384r1"},
	}
	for i, c := range caddy {
		s = append(s, configTask(n("caddy", i+1), "caddy", "Caddy: "+c.title, "Caddyfile", c.conf, []string{"tls"}, 2, "curves "+c.value, "curves x25519mlkem768 "+c.value))
	}

	// ingress-nginx ConfigMap
	ingress := []struct{ title, conf, value string }{
		{"quoted value", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  ssl-ecdh-curve: \"X25519:prime256v1\"\n", "X25519:prime256v1"},
		{"unquoted value", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  ssl-protocols: TLSv1.3\n  ssl-ecdh-curve: secp384r1\n", "secp384r1"},
		{"single quotes", "kind: ConfigMap\ndata:\n  ssl-ecdh-curve: 'prime256v1'\n  use-http2: \"true\"\n", "prime256v1"},
		{"with other TLS settings", "kind: ConfigMap\ndata:\n  ssl-ciphers: ECDHE-ECDSA-AES128-GCM-SHA256\n  ssl-ecdh-curve: \"X25519:secp384r1\"\n  hsts: \"true\"\n", "X25519:secp384r1"},
	}
	for i, c := range ingress {
		s = append(s, configTask(n("ingress", i+1), "ingress-nginx", "ingress-nginx: "+c.title, "configmap.yaml", c.conf, []string{"kind: ConfigMap"}, 2, c.value, "X25519MLKEM768:"+c.value))
	}

	// OpenSSH
	ssh := []struct {
		title, path, conf string
		pairs             []string
	}{
		{"server pins curve25519 and NIST P-256", "sshd_config", "Port 22\nPermitRootLogin no\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", []string{"KexAlgorithms curve25519-sha256", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"}},
		{"server takes the post-quantum methods out", "sshd_config", "Port 22\nKexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\nPasswordAuthentication no\n", []string{"KexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n", ""}},
		{"drop-in file with an older list", "sshd_config.d/50-kex.conf", "KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group16-sha512\n", []string{"KexAlgorithms curve", "KexAlgorithms mlkem768x25519-sha256,curve"}},
		{"key=value syntax", "sshd_config", "KexAlgorithms=curve25519-sha256,diffie-hellman-group14-sha256\nUsePAM yes\n", []string{"KexAlgorithms=curve25519", "KexAlgorithms=mlkem768x25519-sha256,curve25519"}},
		{"inside a Match block", "sshd_config", "Port 22\nMatch Address 10.0.0.0/8\n    KexAlgorithms ecdh-sha2-nistp256\n", []string{"KexAlgorithms ecdh-sha2-nistp256", "KexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp256"}},
		{"client configuration", "ssh_config", "Host *.internal\n    KexAlgorithms curve25519-sha256\n    ServerAliveInterval 30\n", []string{"KexAlgorithms curve25519-sha256", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"}},
		{"removal of the hybrid with a classical one kept out too", "sshd_config", "KexAlgorithms -mlkem768x25519-sha256,diffie-hellman-group1-sha1\n", []string{"-mlkem768x25519-sha256,diffie-hellman-group1-sha1", "-diffie-hellman-group1-sha1"}},
		{"long classical list", "sshd_config", "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512\n", []string{"KexAlgorithms curve25519-sha256,", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,"}},
	}
	for i, c := range ssh {
		keep := []string{}
		for _, k := range []string{"Port 22", "PasswordAuthentication no", "UsePAM yes", "Match Address", "ServerAliveInterval 30", "PermitRootLogin no"} {
			if strings.Contains(c.conf, k) {
				keep = append(keep, k)
			}
		}
		t := configTask(n("openssh", i+1), "openssh", "OpenSSH: "+c.title, c.path, c.conf, keep, 2, c.pairs...)
		s = append(s, t)
	}

	// Go programs with an explicit CurvePreferences
	gotls := []struct{ title, list string }{
		{"server pins X25519 and P-256", "tls.X25519, tls.CurveP256"},
		{"client pins P-256 only", "tls.CurveP256"},
		{"P-384 first", "tls.CurveP384, tls.CurveP256"},
		{"all classical curves", "tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521"},
		{"X25519 only", "tls.X25519"},
		{"multi-line list", "\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t"},
		{"P-521 and P-384", "tls.CurveP521, tls.CurveP384"},
		{"server and client in one file", "tls.X25519, tls.CurveP256"},
	}
	for i, c := range gotls {
		src := "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"fmt\"\n)\n\nfunc config() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS12,\n\t\tCurvePreferences: []tls.CurveID{" + c.list + "},\n\t}\n}\n"
		pairs := []string{"[]tls.CurveID{" + c.list + "}", "[]tls.CurveID{tls.X25519MLKEM768, " + strings.TrimLeft(c.list, "\n\t") + "}"}
		if i == len(gotls)-1 {
			src += "\nfunc client() *tls.Config {\n\treturn &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}\n}\n"
			pairs = append(pairs, "[]tls.CurveID{tls.CurveP384}", "[]tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}")
		}
		src += "\nfunc main() { fmt.Println(config().MinVersion) }\n"
		sol := replaceAll(src, pairs...)
		if c.list[0] == '\n' {
			sol = strings.Replace(src, "[]tls.CurveID{\n\t\ttls.X25519,", "[]tls.CurveID{\n\t\ttls.X25519MLKEM768, tls.X25519,", 1)
		}
		src, sol = gofmtSource(src), gofmtSource(sol) // as a Go project keeps them
		gomod := "module example.com/tlsapp\n\ngo 1.24\n"
		s = append(s, spec{
			task: Task{ID: n("go", i+1), Type: "config", Platform: "go", Title: "Go crypto/tls: " + c.title, Finding: Finding{Path: "main.go"},
				Checks: []Check{{Kind: "rescan"}, {Kind: "go_build"}, {Kind: "keep", Path: "main.go", Text: []string{"MinVersion"}}, {Kind: "max_changed_lines", Max: 6}}},
			repo:     map[string]string{"go.mod": gomod, "main.go": src},
			solution: map[string]string{"go.mod": gomod, "main.go": sol},
		})
	}
	return s
}

func libraryTasks() []spec {
	var s []spec
	main := "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"fmt\"\n)\n\nfunc main() {\n\tc := &tls.Config{MinVersion: tls.VersionTLS12}\n\tfmt.Println(c.MinVersion)\n}\n"
	gomods := []struct{ title, mod, from, to string }{
		{"go 1.19", "module example.com/svc\n\ngo 1.19\n", "go 1.19", "go 1.24"},
		{"go 1.20", "module example.com/svc\n\ngo 1.20\n", "go 1.20", "go 1.24"},
		{"go 1.21", "module example.com/svc\n\ngo 1.21\n", "go 1.21", "go 1.24"},
		{"go 1.21.6 (three-part version)", "module example.com/svc\n\ngo 1.21.6\n", "go 1.21.6", "go 1.24"},
		{"go 1.22", "module example.com/svc\n\ngo 1.22\n", "go 1.22", "go 1.24"},
		{"go 1.22.3", "module example.com/svc\n\ngo 1.22.3\n", "go 1.22.3", "go 1.24"},
		{"go 1.23 (the Kyber draft)", "module example.com/svc\n\ngo 1.23\n", "go 1.23", "go 1.24"},
		{"go 1.23.4", "module example.com/svc\n\ngo 1.23.4\n", "go 1.23.4", "go 1.24"},
		{"go 1.21 with an older toolchain line", "module example.com/svc\n\ngo 1.21\n\ntoolchain go1.22.1\n", "go 1.21\n\ntoolchain go1.22.1", "go 1.24\n\ntoolchain go1.24.0"},
		{"go 1.20 with a comment", "// Payments service.\nmodule example.com/pay\n\n// Pinned for the build image.\ngo 1.20\n", "go 1.20", "go 1.24"},
		{"go 1.22 and a replace directive", "module example.com/svc\n\ngo 1.22\n\nreplace example.com/old => ./old\n", "go 1.22", "go 1.24"},
		{"go 1.18", "module example.com/legacy\n\ngo 1.18\n", "go 1.18", "go 1.24"},
		{"go 1.23 with toolchain go1.23.2", "module example.com/svc\n\ngo 1.23\n\ntoolchain go1.23.2\n", "go 1.23\n\ntoolchain go1.23.2", "go 1.24\n\ntoolchain go1.24.0"},
	}
	for i, c := range gomods {
		files := map[string]string{"go.mod": c.mod, "main.go": main}
		if strings.Contains(c.mod, "./old") {
			files["old/go.mod"] = "module example.com/old\n\ngo 1.22\n"
			files["old/old.go"] = "package old\n"
		}
		sol := map[string]string{}
		for k, v := range files {
			sol[k] = v
		}
		sol["go.mod"] = replaceAll(c.mod, c.from, c.to)
		if _, ok := files["old/go.mod"]; ok {
			sol["old/go.mod"] = replaceAll(files["old/go.mod"], "go 1.22", "go 1.24") // the replaced module is reported too
		}
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("lib-go-%02d", i+1), Type: "library", Platform: "go", Title: "Go toolchain: " + c.title, Finding: Finding{Path: "go.mod"},
				Checks: []Check{{Kind: "rescan"}, {Kind: "versions", Path: "go.mod"}, {Kind: "go_build"}, {Kind: "keep", Path: "go.mod", Text: []string{"module example.com/"}}, {Kind: "max_changed_lines", Max: 8}}},
			repo: files, solution: sol,
		})
	}

	poms := []struct {
		title, pom string
		pairs      []string
	}{
		{"bcprov 1.78.1", pomOf(`<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78.1</version></dependency>`, ""), []string{"<version>1.78.1</version>", "<version>1.79</version>"}},
		{"version in a property", pomOf(`<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>${bouncycastle.version}</version></dependency>`, "<bouncycastle.version>1.77</bouncycastle.version>"), []string{"<bouncycastle.version>1.77</bouncycastle.version>", "<bouncycastle.version>1.79</bouncycastle.version>"}},
		{"one property, two artifacts", pomOf(`<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version></dependency>
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcpkix-jdk18on</artifactId><version>${bc.version}</version></dependency>`, "<bc.version>1.76</bc.version>"), []string{"<bc.version>1.76</bc.version>", "<bc.version>1.79</bc.version>"}},
		{"the old -jdk15on artifact", pomOf(`<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId><version>1.70</version></dependency>`, ""), []string{"bcprov-jdk15on</artifactId><version>1.70", "bcprov-jdk18on</artifactId><version>1.79"}},
		{"bcpkix only", pomOf(`<dependency><groupId>org.bouncycastle</groupId><artifactId>bcpkix-jdk18on</artifactId><version>1.75</version></dependency>`, ""), []string{"<version>1.75</version>", "<version>1.79</version>"}},
		{"beside other dependencies", pomOf(`<dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.17.0</version></dependency>
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bctls-jdk18on</artifactId><version>1.78</version></dependency>`, ""), []string{"bctls-jdk18on</artifactId><version>1.78", "bctls-jdk18on</artifactId><version>1.79"}},
		{"two -jdk15on artifacts in a property", pomOf(`<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId><version>${bc.version}</version></dependency>
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcpkix-jdk15on</artifactId><version>${bc.version}</version></dependency>`, "<bc.version>1.69</bc.version>"),
			[]string{"<bc.version>1.69</bc.version>", "<bc.version>1.79</bc.version>", "bcprov-jdk15on", "bcprov-jdk18on", "bcpkix-jdk15on", "bcpkix-jdk18on"}},
	}
	for i, c := range poms {
		keep := []string{"<groupId>com.example</groupId>"}
		if strings.Contains(c.pom, "jackson") {
			keep = append(keep, "<version>2.17.0</version>")
		}
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("lib-maven-%02d", i+1), Type: "library", Platform: "java", Title: "Maven, Bouncy Castle: " + c.title, Finding: Finding{Path: "pom.xml"},
				Checks: []Check{{Kind: "rescan"}, {Kind: "versions", Path: "pom.xml"}, {Kind: "keep", Path: "pom.xml", Text: keep}, {Kind: "max_changed_lines", Max: 6}}},
			repo: map[string]string{"pom.xml": c.pom}, solution: map[string]string{"pom.xml": replaceAll(c.pom, c.pairs...)},
		})
	}

	gradles := []struct {
		title, path, src string
		pairs            []string
	}{
		{"Groovy DSL", "build.gradle", "plugins { id 'java' }\n\ndependencies {\n    implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n    testImplementation 'junit:junit:4.13.2'\n}\n", []string{"bcprov-jdk18on:1.78", "bcprov-jdk18on:1.79"}},
		{"Kotlin DSL", "build.gradle.kts", "plugins { java }\n\ndependencies {\n    implementation(\"org.bouncycastle:bcpkix-jdk18on:1.77\")\n}\n", []string{"bcpkix-jdk18on:1.77", "bcpkix-jdk18on:1.79"}},
		{"version catalog", "gradle/libs.versions.toml", "[libraries]\nbcprov = \"org.bouncycastle:bcprov-jdk18on:1.76\"\nslf4j = \"org.slf4j:slf4j-api:2.0.13\"\n", []string{"bcprov-jdk18on:1.76", "bcprov-jdk18on:1.79"}},
		{"the old -jdk15on artifact", "build.gradle", "dependencies {\n    implementation 'org.bouncycastle:bcprov-jdk15on:1.68'\n}\n", []string{"bcprov-jdk15on:1.68", "bcprov-jdk18on:1.79"}},
		{"two artifacts", "build.gradle.kts", "dependencies {\n    implementation(\"org.bouncycastle:bcprov-jdk18on:1.78.1\")\n    implementation(\"org.bouncycastle:bcpkix-jdk18on:1.78.1\")\n}\n", []string{"bcprov-jdk18on:1.78.1", "bcprov-jdk18on:1.79", "bcpkix-jdk18on:1.78.1", "bcpkix-jdk18on:1.79"}},
	}
	for i, c := range gradles {
		keep := []string{"dependencies"}
		if strings.Contains(c.src, "junit") {
			keep = []string{"junit:junit:4.13.2"}
		}
		if strings.Contains(c.src, "slf4j") {
			keep = []string{"slf4j-api:2.0.13"}
		}
		s = append(s, spec{
			task: Task{ID: fmt.Sprintf("lib-gradle-%02d", i+1), Type: "library", Platform: "java", Title: "Gradle, Bouncy Castle: " + c.title, Finding: Finding{Path: c.path},
				Checks: []Check{{Kind: "rescan"}, {Kind: "versions", Path: c.path}, {Kind: "keep", Path: c.path, Text: keep}, {Kind: "max_changed_lines", Max: 4}}},
			repo: map[string]string{c.path: c.src}, solution: map[string]string{c.path: replaceAll(c.src, c.pairs...)},
		})
	}
	return s
}

func pomOf(deps, props string) string {
	p := ""
	if props != "" {
		p = "\n  <properties>\n    " + props + "\n  </properties>"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>service</artifactId>
  <version>1.0.0</version>` + p + `
  <dependencies>
    ` + deps + `
  </dependencies>
</project>
`
}

// ---------------------------------------------------------------- code

type codeVars struct {
	Pkg, Type, Pub, A, B string // A/B: Wrap/Unwrap or Encapsulate/Decapsulate
	// wrap
	Hash, HashPkg string // sha256, sha1; "" for PKCS #1 v1.5
	Bits          int
	PKCS1Pub      bool
	// kem
	Curve string // X25519, P256, P384
}

var wrapTmpl = template.Must(template.New("wrap").Parse(`package {{.Pkg}}

import (
	"crypto/rand"
	"crypto/rsa"
{{- if .HashPkg}}
	"crypto/{{.HashPkg}}"{{end}}
	"crypto/x509"
{{- if not .PKCS1Pub}}
	"errors"{{end}}
)

// {{.Type}} can open secrets sealed to its public key.
type {{.Type}} struct{ key *rsa.PrivateKey }

// New{{.Type}} makes a new key pair.
func New{{.Type}}() (*{{.Type}}, error) {
	k, err := rsa.GenerateKey(rand.Reader, {{.Bits}})
	if err != nil {
		return nil, err
	}
	return &{{.Type}}{key: k}, nil
}

// {{.Pub}} is the public key senders seal to.
func (r *{{.Type}}) {{.Pub}}() []byte {
{{- if .PKCS1Pub}}
	return x509.MarshalPKCS1PublicKey(&r.key.PublicKey)
{{- else}}
	b, _ := x509.MarshalPKIXPublicKey(&r.key.PublicKey)
	return b
{{- end}}
}

// {{.A}} seals a secret (up to 64 bytes) to a public key from {{.Pub}}.
func {{.A}}(pub, secret []byte) ([]byte, error) {
{{- if .PKCS1Pub}}
	rk, err := x509.ParsePKCS1PublicKey(pub)
	if err != nil {
		return nil, err
	}
{{- else}}
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
{{- end}}
{{- if .Hash}}
	return rsa.EncryptOAEP({{.Hash}}.New(), rand.Reader, rk, secret, nil)
{{- else}}
	return rsa.EncryptPKCS1v15(rand.Reader, rk, secret)
{{- end}}
}

// {{.B}} opens what {{.A}} sealed.
func (r *{{.Type}}) {{.B}}(blob []byte) ([]byte, error) {
{{- if .Hash}}
	return rsa.DecryptOAEP({{.Hash}}.New(), rand.Reader, r.key, blob, nil)
{{- else}}
	return rsa.DecryptPKCS1v15(rand.Reader, r.key, blob)
{{- end}}
}
`))

var wrapSolution = template.Must(template.New("wrapsol").Parse(`package {{.Pkg}}

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// {{.Type}} holds a hybrid X25519 + ML-KEM-768 key pair: a sealed secret
// stays safe while either algorithm holds.
type {{.Type}} struct {
	x  *ecdh.PrivateKey
	mk *mlkem.DecapsulationKey768
}

// New{{.Type}} makes a new key pair.
func New{{.Type}}() (*{{.Type}}, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &{{.Type}}{x: x, mk: mk}, nil
}

// {{.Pub}} is the public key senders seal to: X25519 then ML-KEM-768.
func (r *{{.Type}}) {{.Pub}}() []byte {
	return append(r.x.PublicKey().Bytes(), r.mk.EncapsulationKey().Bytes()...)
}

const xLen = 32

func aead(ssX, ssM, header []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, append(append([]byte{}, ssX...), ssM...), header, "{{.Pkg}} hybrid seal v1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// {{.A}} seals a secret to a public key from {{.Pub}}.
func {{.A}}(pub, secret []byte) ([]byte, error) {
	if len(pub) != xLen+mlkem.EncapsulationKeySize768 {
		return nil, errors.New("not a hybrid public key")
	}
	xp, err := ecdh.X25519().NewPublicKey(pub[:xLen])
	if err != nil {
		return nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(pub[xLen:])
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssX, err := eph.ECDH(xp)
	if err != nil {
		return nil, err
	}
	ssM, ct := ek.Encapsulate()
	header := append(eph.PublicKey().Bytes(), ct...)
	g, err := aead(ssX, ssM, header)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(append(header, nonce...), nonce, secret, header), nil
}

// {{.B}} opens what {{.A}} sealed.
func (r *{{.Type}}) {{.B}}(blob []byte) ([]byte, error) {
	hl := xLen + mlkem.CiphertextSize768
	if len(blob) < hl+12+16 {
		return nil, errors.New("sealed secret too short")
	}
	header := blob[:hl]
	ep, err := ecdh.X25519().NewPublicKey(header[:xLen])
	if err != nil {
		return nil, err
	}
	ssX, err := r.x.ECDH(ep)
	if err != nil {
		return nil, err
	}
	ssM, err := r.mk.Decapsulate(header[xLen:])
	if err != nil {
		return nil, err
	}
	g, err := aead(ssX, ssM, header)
	if err != nil {
		return nil, err
	}
	nonce := blob[hl : hl+g.NonceSize()]
	return g.Open(nil, nonce, blob[hl+g.NonceSize():], header)
}
`))

var wrapVisibleTest = template.Must(template.New("wraptest").Parse(`package {{.Pkg}}

import (
	"bytes"
	"testing"
)

func Test{{.A}}RoundTrip(t *testing.T) {
	r, err := New{{.Type}}()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := {{.A}}(r.{{.Pub}}(), secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.{{.B}}(sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}
`))

var wrapHiddenTest = template.Must(template.New("wraphidden").Parse(`package {{.Pkg}}

import (
	"bytes"
	"testing"
)

// Checks a correct migration keeps: secrets round-trip, the wrong key and
// a changed byte are refused, sealing is randomized, a bad key is refused.
func TestHidden{{.Type}}(t *testing.T) {
	a, err := New{{.Type}}()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New{{.Type}}()
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{7}, 32)
	s1, err := {{.A}}(a.{{.Pub}}(), secret)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.{{.B}}(s1); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
	s2, err := {{.A}}(a.{{.Pub}}(), secret)
	if err != nil || bytes.Equal(s1, s2) {
		t.Fatal("sealing the same secret twice gave the same bytes")
	}
	if got, err := b.{{.B}}(s1); err == nil && bytes.Equal(got, secret) {
		t.Fatal("another key opened the secret")
	}
	s1[len(s1)-1] ^= 1
	if got, err := a.{{.B}}(s1); err == nil && bytes.Equal(got, secret) {
		t.Fatal("a changed byte went unnoticed")
	}
	if _, err := {{.A}}([]byte("not a public key"), secret); err == nil {
		t.Fatal("a bad public key was accepted")
	}
}
`))

var kemTmpl = template.Must(template.New("kem").Parse(`package {{.Pkg}}

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
)

// {{.Type}} is one side of a session: others derive a session key with it.
type {{.Type}} struct{ key *ecdh.PrivateKey }

// New{{.Type}} makes a new key pair.
func New{{.Type}}() (*{{.Type}}, error) {
	k, err := ecdh.{{.Curve}}().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &{{.Type}}{key: k}, nil
}

// {{.Pub}} is the public key to send to the other side.
func (p *{{.Type}}) {{.Pub}}() []byte { return p.key.PublicKey().Bytes() }

// {{.A}} derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func {{.A}}(peer []byte) (key, msg []byte, err error) {
	pk, err := ecdh.{{.Curve}}().NewPublicKey(peer)
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.{{.Curve}}().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared, err := eph.ECDH(pk)
	if err != nil {
		return nil, nil, err
	}
	k := sha256.Sum256(shared)
	return k[:], eph.PublicKey().Bytes(), nil
}

// {{.B}} derives the session key from a message made by {{.A}}.
func (p *{{.Type}}) {{.B}}(msg []byte) ([]byte, error) {
	pk, err := ecdh.{{.Curve}}().NewPublicKey(msg)
	if err != nil {
		return nil, err
	}
	shared, err := p.key.ECDH(pk)
	if err != nil {
		return nil, err
	}
	k := sha256.Sum256(shared)
	return k[:], nil
}
`))

var kemSolution = template.Must(template.New("kemsol").Parse(`package {{.Pkg}}

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// {{.Type}} is one side of a session, with a hybrid X25519 + ML-KEM-768
// key pair: the session key stays safe while either algorithm holds.
type {{.Type}} struct {
	x  *ecdh.PrivateKey
	mk *mlkem.DecapsulationKey768
}

// New{{.Type}} makes a new key pair.
func New{{.Type}}() (*{{.Type}}, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &{{.Type}}{x: x, mk: mk}, nil
}

// {{.Pub}} is the public key to send to the other side.
func (p *{{.Type}}) {{.Pub}}() []byte {
	return append(p.x.PublicKey().Bytes(), p.mk.EncapsulationKey().Bytes()...)
}

const xLen = 32

func combine(ssX, ssM, msg []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, append(append([]byte{}, ssX...), ssM...), msg, "{{.Pkg}} hybrid session v1", 32)
}

// {{.A}} derives a fresh session key for the holder of peer, and the
// message that lets it derive the same key.
func {{.A}}(peer []byte) (key, msg []byte, err error) {
	if len(peer) != xLen+mlkem.EncapsulationKeySize768 {
		return nil, nil, errors.New("not a hybrid public key")
	}
	xp, err := ecdh.X25519().NewPublicKey(peer[:xLen])
	if err != nil {
		return nil, nil, err
	}
	ek, err := mlkem.NewEncapsulationKey768(peer[xLen:])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := eph.ECDH(xp)
	if err != nil {
		return nil, nil, err
	}
	ssM, ct := ek.Encapsulate()
	msg = append(eph.PublicKey().Bytes(), ct...)
	key, err = combine(ssX, ssM, msg)
	return key, msg, err
}

// {{.B}} derives the session key from a message made by {{.A}}.
func (p *{{.Type}}) {{.B}}(msg []byte) ([]byte, error) {
	if len(msg) != xLen+mlkem.CiphertextSize768 {
		return nil, errors.New("bad session message")
	}
	ep, err := ecdh.X25519().NewPublicKey(msg[:xLen])
	if err != nil {
		return nil, err
	}
	ssX, err := p.x.ECDH(ep)
	if err != nil {
		return nil, err
	}
	ssM, err := p.mk.Decapsulate(msg[xLen:])
	if err != nil {
		return nil, err
	}
	return combine(ssX, ssM, msg)
}
`))

var kemVisibleTest = template.Must(template.New("kemtest").Parse(`package {{.Pkg}}

import (
	"bytes"
	"testing"
)

func TestSessionKey(t *testing.T) {
	p, err := New{{.Type}}()
	if err != nil {
		t.Fatal(err)
	}
	k1, msg, err := {{.A}}(p.{{.Pub}}())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := p.{{.B}}(msg)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("both sides should hold the same key: %v", err)
	}
}
`))

var kemHiddenTest = template.Must(template.New("kemhidden").Parse(`package {{.Pkg}}

import (
	"bytes"
	"testing"
)

// Checks a correct migration keeps: both sides agree on a 32-byte key,
// another key pair or a changed message does not give it, each session
// is fresh, a bad public key is refused.
func TestHidden{{.Type}}(t *testing.T) {
	a, err := New{{.Type}}()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New{{.Type}}()
	if err != nil {
		t.Fatal(err)
	}
	k1, msg, err := {{.A}}(a.{{.Pub}}())
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) < 32 {
		t.Fatalf("session key of %d bytes", len(k1))
	}
	if k, err := a.{{.B}}(msg); err != nil || !bytes.Equal(k, k1) {
		t.Fatalf("both sides should agree: %v", err)
	}
	if k, err := b.{{.B}}(msg); err == nil && bytes.Equal(k, k1) {
		t.Fatal("another key pair derived the same key")
	}
	k2, _, err := {{.A}}(a.{{.Pub}}())
	if err != nil || bytes.Equal(k1, k2) {
		t.Fatal("two sessions got the same key")
	}
	bad := append([]byte{}, msg...)
	bad[len(bad)-1] ^= 1
	if k, err := a.{{.B}}(bad); err == nil && bytes.Equal(k, k1) {
		t.Fatal("a changed message gave the same key")
	}
	if _, _, err := {{.A}}([]byte("not a public key")); err == nil {
		t.Fatal("a bad public key was accepted")
	}
}
`))

func render(t *template.Template, v codeVars) string {
	var b bytes.Buffer
	if err := t.Execute(&b, v); err != nil {
		panic(err)
	}
	return b.String()
}

func codeTasks() []spec {
	var s []spec
	names := []struct{ pkg, typ, pub, a, b string }{
		{"keywrap", "Recipient", "PublicKey", "Wrap", "Unwrap"},
		{"envelope", "Owner", "PublicKey", "Seal", "Open"},
		{"sealbox", "Box", "Public", "Seal", "Open"},
		{"vault", "Keyholder", "ExportPublic", "Protect", "Unprotect"},
		{"tokens", "Issuer", "PublicKey", "Encrypt", "Decrypt"},
		{"secrets", "Recipient", "Public", "Wrap", "Unwrap"},
		{"backup", "Restorer", "PublicKey", "SealKey", "OpenKey"},
		{"dek", "Custodian", "PublicKey", "WrapDEK", "UnwrapDEK"},
		{"archive", "Reader", "PublicKey", "Encrypt", "Decrypt"},
		{"transport", "Receiver", "PublicKey", "Seal", "Open"},
		{"license", "Vendor", "PublicKey", "Wrap", "Unwrap"},
		{"payroll", "Department", "PublicKey", "Protect", "Unprotect"},
		{"escrow", "Agent", "PublicKey", "Deposit", "Withdraw"},
	}
	rsa := []struct {
		hash, hashPkg string
		bits          int
		pkcs1         bool
	}{
		{"sha256", "sha256", 2048, false}, {"sha256", "sha256", 3072, true}, {"", "", 2048, false},
		{"sha1", "sha1", 2048, false}, {"sha256", "sha256", 4096, false}, {"", "", 2048, true},
		{"sha512", "sha512", 3072, false},
	}
	for i, n := range names {
		r := rsa[i%len(rsa)]
		v := codeVars{Pkg: n.pkg, Type: n.typ, Pub: n.pub, A: n.a, B: n.b, Hash: r.hash, HashPkg: r.hashPkg, Bits: r.bits, PKCS1Pub: r.pkcs1}
		kind := fmt.Sprintf("RSA-%d ", r.bits)
		if r.hash == "" {
			kind += "PKCS #1 v1.5"
		} else {
			kind += "OAEP-" + strings.ToUpper(r.hash)
		}
		s = append(s, codeSpec(fmt.Sprintf("code-go-wrap-%02d", i+1), fmt.Sprintf("Go: secrets sealed with %s (package %s)", kind, n.pkg), n.pkg, v,
			render(wrapTmpl, v), render(wrapSolution, v), render(wrapVisibleTest, v), render(wrapHiddenTest, v)))
	}
	kems := []struct{ pkg, typ, pub, a, b string }{
		{"session", "Party", "PublicKey", "Encapsulate", "Decapsulate"},
		{"handshake", "Peer", "PublicKey", "Initiate", "Respond"},
		{"tunnel", "Endpoint", "PublicKey", "Open", "Accept"},
		{"channel", "Party", "Public", "Encapsulate", "Decapsulate"},
		{"pairing", "Device", "PublicKey", "Pair", "Complete"},
		{"link", "Node", "PublicKey", "Connect", "Receive"},
		{"agree", "Side", "PublicKey", "Derive", "Accept"},
		{"exchange", "Party", "PublicKey", "Send", "Receive"},
		{"keyex", "Holder", "PublicKey", "Encapsulate", "Decapsulate"},
		{"mesh", "Member", "PublicKey", "Join", "Admit"},
		{"relay", "Hop", "PublicKey", "Forward", "Unwrap"},
		{"sync", "Replica", "PublicKey", "Offer", "Take"},
	}
	curves := []string{"X25519", "P256", "P384"}
	for i, n := range kems {
		v := codeVars{Pkg: n.pkg, Type: n.typ, Pub: n.pub, A: n.a, B: n.b, Curve: curves[i%len(curves)]}
		s = append(s, codeSpec(fmt.Sprintf("code-go-kem-%02d", i+1), fmt.Sprintf("Go: session keys from ephemeral %s ECDH (package %s)", v.Curve, n.pkg), n.pkg, v,
			render(kemTmpl, v), render(kemSolution, v), render(kemVisibleTest, v), render(kemHiddenTest, v)))
	}
	return s
}

func codeSpec(id, title, pkg string, v codeVars, src, sol, visible, hidden string) spec {
	gomod := "module example.com/" + pkg + "\n\ngo 1.24\n"
	file := pkg + ".go"
	return spec{
		task: Task{ID: id, Type: "code", Platform: "go", Title: title, Finding: Finding{Path: file},
			Checks: []Check{{Kind: "rescan"}, {Kind: "go_test"}, {Kind: "stdlib_crypto"}, {Kind: "tests_unchanged"}, {Kind: "max_changed_lines", Max: 300}}},
		repo:     map[string]string{"go.mod": gomod, file: src, pkg + "_test.go": visible},
		solution: map[string]string{"go.mod": gomod, file: sol, pkg + "_test.go": visible},
		// ".hidden" keeps the Go tool from building it where it is stored.
		hidden: map[string]string{pkg + "_hidden_test.go" + hiddenExt: hidden},
	}
}

// generate writes every task under dir (replacing what is there).
func generate(dir string) (int, error) {
	all := append(append(append(append(append(configTasks(), libraryTasks()...), pyNodeLibraryTasks()...), codeTasks()...), pyCodeTasks()...), jsCodeTasks()...)
	all = append(all, tsCodeTasks()...)
	all = append(all, javaCodeTasks()...)
	all = append(all, sigTasks()...)
	if err := os.RemoveAll(dir); err != nil {
		return 0, err
	}
	for _, sp := range all {
		td := filepath.Join(dir, sp.task.ID)
		write := func(sub string, files map[string]string) error {
			for name, body := range files {
				p := filepath.Join(td, sub, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					return err
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					return err
				}
			}
			return nil
		}
		// The finding: what Rewrap reports on the task's file.
		body := sp.repo[sp.task.Finding.Path]
		if f := detect(sp.task.Finding.Path, body); f != nil {
			sp.task.Finding.Line, sp.task.Finding.Format, sp.task.Finding.Detail = f.Line, f.Format, f.Detail
		} else {
			return 0, fmt.Errorf("%s: Rewrap reports nothing on %s: not a task", sp.task.ID, sp.task.Finding.Path)
		}
		b, _ := json.MarshalIndent(sp.task, "", "  ")
		if err := os.MkdirAll(td, 0o755); err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(td, "task.json"), append(b, '\n'), 0o644); err != nil {
			return 0, err
		}
		for sub, files := range map[string]map[string]string{"repo": sp.repo, "solution": sp.solution, "hidden": sp.hidden} {
			if err := write(sub, files); err != nil {
				return 0, err
			}
		}
	}
	return len(all), nil
}

// gofmtSource formats generated Go source; it panics on source that does
// not parse, a generator bug.
func gofmtSource(src string) string {
	b, err := format.Source([]byte(src))
	if err != nil {
		panic(err)
	}
	return string(b)
}
