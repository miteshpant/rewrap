// Package remediate holds configuration guidance for turning on hybrid
// post-quantum key exchange (X25519MLKEM768) on common servers, proxies and
// load balancers. Every snippet keeps classical groups as a fallback, so
// clients without post-quantum support still connect.
//
// Where a product's exact option names or version requirements could not be
// confirmed from its own documentation, the guidance says what to look for
// instead of guessing.
package remediate

import "strings"

// Platform is the guidance for one server, proxy or service.
type Platform struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // config (a snippet to apply) or guidance (steps)
	Requires string `json:"requires"`
	Config   string `json:"config"`
	Notes    string `json:"notes,omitempty"`
	Verify   string `json:"verify"`
}

const verifyTLS = "rewrap pqcheck tls://<host>:443   # the path tolerates the larger handshake\nrewrap scan tls://<host>:443      # the server negotiates X25519MLKEM768"

// Platforms lists the guidance.
func Platforms() []Platform {
	return []Platform{
		{ID: "nginx", Name: "nginx", Kind: "config",
			Requires: "nginx linked against OpenSSL 3.5 or later (check with `nginx -V`)",
			Config:   "# http { ... } or server { ... }\nssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
			Notes:    "ssl_ecdh_curve passes the list to OpenSSL; with an older OpenSSL the unknown group makes nginx fail to start, so check the OpenSSL version first. Reload with `nginx -t && nginx -s reload`.",
			Verify:   verifyTLS},
		{ID: "apache", Name: "Apache httpd (mod_ssl)", Kind: "config",
			Requires: "httpd linked against OpenSSL 3.5 or later",
			Config:   "# in the virtual host or server config\nSSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1",
			Notes:    "Check with `apachectl configtest`; an unknown group name is rejected at startup.",
			Verify:   verifyTLS},
		{ID: "haproxy", Name: "HAProxy", Kind: "config",
			Requires: "HAProxy built with OpenSSL 3.5 or later (`haproxy -vv` shows the OpenSSL version)",
			Config:   "global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256",
			Notes:    "Or per listener: `bind :443 ssl crt /etc/haproxy/cert.pem curves X25519MLKEM768:X25519:P-256`. Validate with `haproxy -c -f /etc/haproxy/haproxy.cfg`.",
			Verify:   verifyTLS},
		{ID: "caddy", Name: "Caddy", Kind: "config",
			Requires: "Caddy built with Go 1.24 or later, which offers X25519MLKEM768 by default",
			Config:   "# Nothing to add: the default already offers X25519MLKEM768.\n# If your Caddyfile sets curves, keep the hybrid group first and the\n# classical ones after it, for clients without X25519MLKEM768 or X25519:\ntls {\n    curves x25519mlkem768 x25519 secp256r1\n}",
			Notes:    "Check `caddy version` and its release notes for the Go version it was built with.",
			Verify:   verifyTLS},
		{ID: "envoy", Name: "Envoy", Kind: "config",
			Requires: "an Envoy release whose BoringSSL supports X25519MLKEM768 (check your release notes)",
			Config:   "common_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_2\n    ecdh_curves: [\"X25519MLKEM768\", \"X25519\", \"P-256\"]",
			Notes:    "Applies to DownstreamTlsContext (clients connecting to Envoy) and UpstreamTlsContext (Envoy connecting to services).",
			Verify:   verifyTLS},
		{ID: "go", Name: "Go programs (crypto/tls)", Kind: "config",
			Requires: "Go 1.24 or later: X25519MLKEM768 is on by default",
			Config:   "// Prefer leaving CurvePreferences unset. If you must set it:\ncfg := &tls.Config{\n\tMinVersion:       tls.VersionTLS12,\n\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},\n}",
			Notes:    "`rewrap libs` reports the Go version a binary was built with. GODEBUG=tlsmlkem=0 turns the hybrid group off: make sure it is not set.",
			Verify:   verifyTLS},
		{ID: "ingress-nginx", Name: "Kubernetes ingress-nginx", Kind: "config",
			Requires: "a controller image whose nginx is linked against OpenSSL 3.5 or later (check the image's release notes)",
			Config:   "# ConfigMap of the controller\ndata:\n  ssl-protocols: \"TLSv1.2 TLSv1.3\"\n  ssl-ecdh-curve: \"X25519MLKEM768:X25519:prime256v1\"",
			Notes:    "The controller reloads nginx when the ConfigMap changes; watch its logs for configuration errors.",
			Verify:   verifyTLS},
		{ID: "aws-elb", Name: "AWS Application and Network Load Balancers", Kind: "guidance",
			Requires: "a post-quantum TLS security policy for the listener",
			Config:   "aws elbv2 describe-ssl-policies --query 'SslPolicies[].Name' --output text | tr '\\t' '\\n' | grep PQ\naws elbv2 modify-listener --listener-arn <arn> --ssl-policy <policy with PQ in its name>",
			Notes:    "AWS names its post-quantum TLS policies with \"PQ\"; pick one that also keeps the TLS versions your clients need. `rewrap aws` lists listeners without one. Policies keep classical groups for older clients.",
			Verify:   verifyTLS},
		{ID: "cdn", Name: "CDNs and managed front doors", Kind: "guidance",
			Requires: "your provider's post-quantum TLS support between clients and the edge, and between the edge and your origin",
			Config:   "1. Check the provider's documentation for hybrid ML-KEM (X25519MLKEM768) support on the client side and the origin side.\n2. Enable it where it is a setting.\n3. Configure your origin as above so the edge-to-origin hop is post-quantum too.",
			Notes:    "Edge support alone leaves the edge-to-origin connection classical.",
			Verify:   verifyTLS},
	}
}

// Get finds a platform by ID (case-insensitive).
func Get(id string) (Platform, bool) {
	for _, p := range Platforms() {
		if strings.EqualFold(p.ID, id) {
			return p, true
		}
	}
	return Platform{}, false
}
