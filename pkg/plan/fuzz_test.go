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

// FuzzImport: owner lists (CSV or ServiceNow JSON) are uploaded through the
// API; importing, merging and matching must never panic, and what an import
// produces must always be a valid plan configuration.
func FuzzImport(f *testing.F) {
	f.Add([]byte("Application,Owner,Host name,S3 bucket\nPay,Priya,pay-01.corp,pay-archive\n"))
	f.Add([]byte(`{"result":[{"name":"b1","u_application":{"display_value":"Backup"},"owned_by":{"display_value":"Lee"},"fqdn":"b1.corp"}]}`))
	f.Add([]byte("Svc;Who;Location\nX;Y;https://x.example/a;s3://b;/srv/x\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		im, err := Import(b, ImportOptions{})
		if err != nil {
			return
		}
		c, _, _, _ := Merge(&Config{}, im.Systems, "fuzz")
		if err := c.Validate(); err != nil {
			t.Fatalf("an import produced an invalid configuration: %v\n%+v", err, im.Systems)
		}
		for _, s := range c.Systems {
			for _, p := range s.Patterns {
				MatchOn(p, "h", c.Systems)
			}
		}
	})
}
