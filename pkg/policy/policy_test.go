package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/miteshpant/rewrap/pkg/rwp"
)

func hdr(policy string, types ...string) *rwp.Header {
	h := &rwp.Header{Policy: policy}
	for _, t := range types {
		h.Recipients = append(h.Recipients, rwp.Recipient{Type: t})
	}
	return h
}

func TestBuiltins(t *testing.T) {
	s := Builtin()
	p, ok := s.Get("pq-hybrid")
	if !ok || p.KEM != "X25519MLKEM768" || p.Deprecated {
		t.Fatalf("pq-hybrid = %+v", p)
	}
	if s.Default != "pq-hybrid" {
		t.Fatalf("default = %q", s.Default)
	}
	l, ok := s.Get("legacy-x25519")
	if !ok || !l.Deprecated {
		t.Fatalf("legacy policy = %+v", l)
	}
}

func TestCompliance(t *testing.T) {
	s := Builtin()
	cases := []struct {
		name   string
		h      *rwp.Header
		target string
		want   bool
	}{
		{"hybrid ok", hdr("pq-hybrid", "X25519MLKEM768"), "pq-hybrid", true},
		{"classical recipient", hdr("pq-hybrid", "X25519"), "pq-hybrid", false},
		{"mixed recipients: one weak recipient weakens the file", hdr("pq-hybrid", "X25519MLKEM768", "X25519"), "pq-hybrid", false},
		{"other policy name but compliant recipients", hdr("legacy-x25519", "X25519MLKEM768"), "pq-hybrid", false},
		{"long-term needs its own policy", hdr("pq-hybrid", "X25519MLKEM768"), "pq-hybrid-25y", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, reason := s.Compliant(c.h, c.target)
			if ok != c.want {
				t.Fatalf("Compliant = %v (%s), want %v", ok, reason, c.want)
			}
			if !ok && reason == "" {
				t.Fatal("non-compliance without reason")
			}
		})
	}
}

func TestUnknownTarget(t *testing.T) {
	if ok, _ := Builtin().Compliant(hdr("x", "X25519MLKEM768"), "nope"); ok {
		t.Fatal("unknown target policy should never be compliant")
	}
}

func TestLoadMergesWithBuiltins(t *testing.T) {
	p := filepath.Join(t.TempDir(), "policies.json")
	os.WriteFile(p, []byte(`{
	  "default": "patients",
	  "policies": [
	    {"name": "patients", "description": "PHI", "kem": "X25519MLKEM768", "secrecy_years": 30}
	  ]
	}`), 0o644)
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Default != "patients" {
		t.Fatalf("default %q", s.Default)
	}
	if pp, ok := s.Get("patients"); !ok || pp.SecrecyYears != 30 {
		t.Fatalf("custom policy %+v", pp)
	}
	if _, ok := s.Get("pq-hybrid"); !ok {
		t.Fatal("builtins lost after load")
	}
}

func TestLoadValidation(t *testing.T) {
	dir := t.TempDir()
	bad := map[string]string{
		"unknown kem":     `{"policies":[{"name":"x","kem":"RSA-OAEP"}]}`,
		"missing name":    `{"policies":[{"kem":"X25519MLKEM768"}]}`,
		"unknown default": `{"default":"ghost","policies":[]}`,
		"not json":        `{`,
	}
	for name, body := range bad {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}
