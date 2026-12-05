package policy

import "testing"

// FuzzParse: policy files are uploaded through the API.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"default":"x","policies":[{"name":"x","kem":"X25519MLKEM768","secrecy_years":10}]}`))
	f.Add([]byte(`{"policies":[{"name":"p","format":"openpgp","kem":"ML-KEM-768+X25519"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Parse(b)
		if err != nil {
			return
		}
		for _, n := range s.Names() {
			if p, ok := s.Get(n); ok {
				p.EffectiveFormat()
			}
		}
	})
}
