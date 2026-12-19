package sources

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const good = `{
  "version": 1,
  "generator": "hand",
  "sources": [
    {"id": "backups", "type": "s3", "location": "s3://corp-backups/2026/", "system": "payroll", "labels": {"zone": "aws-prod"}},
    {"type": "path", "location": "/srv/archive"},
    {"type": "tls", "location": "api.example.com:443"},
    {"type": "postgres", "location": "postgres://scanner@db.internal:5432/app", "credential": "env:PGPASSWORD"},
    {"type": "aws", "location": "aws://123456789012/eu-west-1", "found_by": "aws-organizations"}
  ]
}`

func TestReadGood(t *testing.T) {
	l, err := Read(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Sources) != 5 || l.Sources[0].Labels["zone"] != "aws-prod" {
		t.Fatalf("got %+v", l)
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"version":         `{"version":2,"sources":[]}`,
		"unknown type":    `{"version":1,"sources":[{"type":"ftp","location":"ftp://x"}]}`,
		"unknown field":   `{"version":1,"sources":[{"type":"path","location":"/x","secret":"y"}]}`,
		"password in URL": `{"version":1,"sources":[{"type":"postgres","location":"postgres://u:hunter2@db/app"}]}`,
		"secret in query": `{"version":1,"sources":[{"type":"postgres","location":"postgres://u@db/app?password=x"}]}`,
		"literal secret":  `{"version":1,"sources":[{"type":"postgres","location":"postgres://u@db/app","credential":"hunter2"}]}`,
		"relative file":   `{"version":1,"sources":[{"type":"postgres","location":"postgres://u@db/app","credential":"file:pw.txt"}]}`,
		"wrong scheme":    `{"version":1,"sources":[{"type":"s3","location":"gs://bucket"}]}`,
		"path as URL":     `{"version":1,"sources":[{"type":"path","location":"s3://bucket"}]}`,
		"duplicate id":    `{"version":1,"sources":[{"id":"a","type":"path","location":"/x"},{"id":"a","type":"path","location":"/y"}]}`,
		"control char":    `{"version":1,"sources":[{"type":"path","location":"/x\u0007"}]}`,
		"bad label":       `{"version":1,"sources":[{"type":"path","location":"/x","labels":{"Zone":"a"}}]}`,
		"two values":      `{"version":1,"sources":[]} {}`,
		"empty location":  `{"version":1,"sources":[{"type":"path","location":""}]}`,
		"host-less tls":   `{"version":1,"sources":[{"type":"tls","location":"tls://"}]}`,
	}
	for name, in := range cases {
		if _, err := Read(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A secret must never come back in an error message.
func TestErrorsDoNotEchoSecrets(t *testing.T) {
	_, err := Read(strings.NewReader(`{"version":1,"sources":[{"type":"postgres","location":"postgres://u:hunter2@db/app","credential":"hunter3"}]}`))
	if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "hunter3") {
		t.Fatalf("error %v", err)
	}
}

func TestWriteIsStable(t *testing.T) {
	l, err := Read(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	var a, b bytes.Buffer
	if err := Write(&a, l); err != nil {
		t.Fatal(err)
	}
	l2, err := Read(bytes.NewReader(a.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(&b, l2); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() || !strings.HasPrefix(a.String(), "{\n  \"version\": 1,") {
		t.Fatalf("not stable:\n%s\n%s", a.String(), b.String())
	}
}

func TestResolve(t *testing.T) {
	t.Setenv("REWRAP_TEST_PW", "s3cret")
	if v, err := Resolve("env:REWRAP_TEST_PW"); err != nil || v != "s3cret" {
		t.Fatalf("env: %q %v", v, err)
	}
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := Resolve("file:" + p); err != nil || v != "from-file" {
		t.Fatalf("file: %q %v", v, err)
	}
	if _, err := Resolve("env:REWRAP_TEST_UNSET_VARIABLE"); err == nil {
		t.Fatal("unset variable resolved")
	}
	if _, err := Resolve("hunter2"); err == nil {
		t.Fatal("a literal resolved")
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(good))
	f.Add([]byte(`{"version":1,"sources":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Read(bytes.NewReader(b))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := Write(&out, l); err != nil {
			t.Fatalf("a list that read cannot be written: %v", err)
		}
	})
}
