//go:build go1.27

package sig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// TestStatementMatchesSpec rebuilds what spec/RWS-v1.md says is signed, from
// the envelope's JSON fields, and checks both halves of a hybrid signature
// with independent implementations: crypto/ed25519 and the standard
// library's crypto/mldsa (not the CIRCL code that signs). crypto/mldsa's
// verification API needs Go 1.27, hence the build constraint.
func TestStatementMatchesSpec(t *testing.T) {
	h := Hybrid{}
	pub, priv, _ := h.GenerateKey(rand.Reader)
	doc := []byte("the document")
	env, err := SignDocument(SignRequest{Scheme: h, KID: "rk_0123456789abcdef", Private: priv, Public: pub, Name: "a\nb.pdf",
		Document: bytes.NewReader(doc), Anchors: []Anchor{NewAnchor("old sig.asc", []byte("x")), NewAnchor("c:d.sig", []byte("y"))},
		Time: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := env.Marshal()
	e, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	sum := sha512.Sum512(doc)
	if e.Name != "a b.pdf" || !bytes.Equal(e.SHA512, sum[:]) || e.Signed != "2026-12-01T00:00:00Z" {
		t.Fatalf("envelope fields: %+v", e)
	}
	var st strings.Builder
	st.WriteString("rewrap-signature-v1\nalg:" + e.Alg + "\nkid:" + e.KID + "\nname:" + e.Name + "\nsigned:" + e.Signed + "\nsha512:" + b64(e.SHA512) + "\n")
	for _, a := range e.Anchors {
		st.WriteString("anchor:" + a.Name + ":" + b64(a.SHA512) + "\n")
	}
	m := append([]byte("rewrap/v1/sig/Ed25519MLDSA65\x00"), st.String()...)

	// Keys: Ed25519 seed || ML-DSA-65 seed; public Ed25519 || ML-DSA-65.
	if !bytes.Equal(ed25519.NewKeyFromSeed(priv[:32]).Public().(ed25519.PublicKey), pub[:32]) {
		t.Fatal("Ed25519 public key is not derived from the seed")
	}
	if !ed25519.Verify(pub[:32], m, e.Sig[:64]) {
		t.Fatal("Ed25519 half does not verify over the statement in the spec")
	}
	mp, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub[32:])
	if err != nil {
		t.Skipf("crypto/mldsa unavailable (FIPS v1.0.0 module?): %v", err)
	}
	if sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), priv[32:]); err != nil || !bytes.Equal(sk.PublicKey().Bytes(), pub[32:]) {
		t.Fatalf("ML-DSA-65 public key is not KeyGen_internal(seed): %v", err)
	}
	if err := mldsa.Verify(mp, m, e.Sig[64:], &mldsa.Options{Context: "rewrap/v1"}); err != nil {
		t.Fatalf("ML-DSA-65 half does not verify over the statement in the spec: %v", err)
	}
}
