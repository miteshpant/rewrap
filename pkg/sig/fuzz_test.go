package sig

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// FuzzEnvelope: signature files are untrusted; parsing and verification must
// never accept a signature that was not made over the document.
func FuzzEnvelope(f *testing.F) {
	pub, _, _ := Hybrid{}.GenerateKey(rand.Reader)
	f.Add([]byte(`{"v":1,"signatures":[]}`), []byte("doc"))
	f.Add([]byte(`{}`), []byte(""))
	f.Fuzz(func(t *testing.T, env, doc []byte) {
		e, err := ParseEnvelope(env)
		if err != nil {
			return
		}
		if r, err := e.Verify(bytes.NewReader(doc), pub, nil); err == nil && r.Valid {
			t.Fatalf("forged envelope verified: %s", env)
		}
	})
}
