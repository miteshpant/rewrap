package agex

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestKeygenAndPostQuantumDetection(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id.String(), "AGE-SECRET-KEY-PQ-1") || !strings.HasPrefix(id.Recipient().String(), "age1pq1") {
		t.Fatalf("unexpected encodings %q %q", id.String()[:20], id.Recipient().String()[:10])
	}
	classic, _ := age.GenerateX25519Identity()
	for _, armored := range []bool{false, true} {
		var pq, old bytes.Buffer
		if err := Encrypt(&pq, strings.NewReader("x"), []age.Recipient{id.Recipient()}, armored); err != nil {
			t.Fatal(err)
		}
		if err := Encrypt(&old, strings.NewReader("x"), []age.Recipient{classic.Recipient()}, armored); err != nil {
			t.Fatal(err)
		}
		if !IsPostQuantum(pq.Bytes()) || IsPostQuantum(old.Bytes()) {
			t.Fatalf("armored=%v: detection wrong", armored)
		}
		r, err := Decrypt(bytes.NewReader(pq.Bytes()), []age.Identity{id})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		if string(b) != "x" {
			t.Fatal("round trip")
		}
	}
}

func TestParseIdentitiesAndRecipients(t *testing.T) {
	id, _ := GenerateIdentity()
	ids, err := ParseIdentities(strings.NewReader("# comment\n" + id.String() + "\n"))
	if err != nil || len(ids) != 1 {
		t.Fatalf("identities %v %v", ids, err)
	}
	rs, err := ParseRecipients(strings.NewReader(id.Recipient().String() + "\n"))
	if err != nil || len(rs) != 1 {
		t.Fatalf("recipients %v %v", rs, err)
	}
	classic, _ := age.GenerateX25519Identity()
	if _, err := ParseRecipients(strings.NewReader(classic.Recipient().String())); err == nil || !strings.Contains(err.Error(), "not post-quantum") {
		t.Fatalf("classical recipient accepted: %v", err)
	}
}
