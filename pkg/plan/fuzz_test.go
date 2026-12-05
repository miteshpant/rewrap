package plan

import "testing"

// FuzzParseConfig: the planning file is uploaded through the API; parsing
// and matching must never panic.
func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{"systems":[{"id":"a","name":"A","patterns":["s3://b/*x?"],"classification":"restricted","target_date":"2027-01-31"}]}`))
	f.Add([]byte(`{"exceptions":[{"id":"e","pattern":"/x","reason":"r","approver":"y","expires":"2027-01-01"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseConfig(b)
		if err != nil {
			return
		}
		for _, s := range c.Systems {
			for _, p := range s.Patterns {
				Match(p, c.Systems)
			}
		}
	})
}
