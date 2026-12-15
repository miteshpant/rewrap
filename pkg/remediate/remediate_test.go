package remediate

import (
	"strings"
	"testing"
)

func TestPlatforms(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Platforms() {
		if seen[p.ID] {
			t.Fatalf("duplicate %s", p.ID)
		}
		seen[p.ID] = true
		if p.Name == "" || p.Config == "" || p.Requires == "" || p.Verify == "" {
			t.Errorf("%s incomplete: %+v", p.ID, p)
		}
		// Every snippet keeps a classical fallback, so old clients still connect.
		if p.Kind == "config" && !strings.Contains(strings.ToLower(p.Config), "x25519") {
			t.Errorf("%s: no X25519 fallback in %q", p.ID, p.Config)
		}
		// ... and a P-256 one where curves are listed, for clients without
		// X25519 such as some FIPS-mode clients (QA MIG-16).
		if c := strings.ToLower(p.Config); p.Kind == "config" && strings.Contains(c, "x25519mlkem768") && strings.Contains(c, "curve") &&
			!strings.Contains(c, "p-256") && !strings.Contains(c, "prime256v1") && !strings.Contains(c, "secp256r1") && !strings.Contains(c, "curvep256") {
			t.Errorf("%s: no P-256 fallback in %q", p.ID, p.Config)
		}
	}
	for _, id := range []string{"nginx", "apache", "haproxy", "caddy", "envoy", "go", "ingress-nginx", "aws-elb"} {
		if _, ok := Get(id); !ok {
			t.Errorf("missing platform %s", id)
		}
	}
	if p, _ := Get("NGINX"); !strings.Contains(p.Config, "ssl_ecdh_curve X25519MLKEM768:X25519") {
		t.Errorf("nginx snippet: %q", p.Config)
	}
}
