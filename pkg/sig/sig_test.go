package sig

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestSchemes(t *testing.T) {
	for _, s := range []Scheme{Hybrid{}, Ed25519{}} {
		t.Run(s.Name(), func(t *testing.T) {
			pub, priv, err := s.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if p, err := s.PublicKey(priv); err != nil || !bytes.Equal(p, pub) {
				t.Fatalf("PublicKey(priv) mismatch: %v", err)
			}
			msg := []byte("contract v3")
			sg, err := s.Sign(priv, msg)
			if err != nil {
				t.Fatal(err)
			}
			if !s.Verify(pub, msg, sg) {
				t.Fatal("valid signature rejected")
			}
			if s.Verify(pub, []byte("contract v4"), sg) {
				t.Fatal("signature verified for another message")
			}
			pub2, _, _ := s.GenerateKey(rand.Reader)
			if s.Verify(pub2, msg, sg) {
				t.Fatal("signature verified under another key")
			}
		})
	}
	if !(Hybrid{}).PostQuantum() || (Ed25519{}).PostQuantum() {
		t.Fatal("PostQuantum flags")
	}
}

func TestHybridNeedsBothHalves(t *testing.T) {
	h := Hybrid{}
	pub, priv, _ := h.GenerateKey(rand.Reader)
	msg := []byte("m")
	sg, _ := h.Sign(priv, msg)
	for _, pos := range []int{0, 63, 64, len(sg) - 1} { // classical half, boundary, ML-DSA half
		bad := bytes.Clone(sg)
		bad[pos] ^= 1
		if h.Verify(pub, msg, bad) {
			t.Fatalf("flipping byte %d did not break verification", pos)
		}
	}
	// Stripping to the classical half must fail (no downgrade).
	if h.Verify(pub, msg, sg[:64]) {
		t.Fatal("classical-only signature accepted")
	}
}

func TestEnvelopeSignVerify(t *testing.T) {
	h := Hybrid{}
	pub, priv, _ := h.GenerateKey(rand.Reader)
	doc := []byte("the document")
	oldSig := []byte("-----BEGIN PGP SIGNATURE-----\nclassical\n-----END PGP SIGNATURE-----\n")
	env, err := SignDocument(SignRequest{
		Scheme: h, KID: "rk_x", Private: priv, Public: pub, Name: "doc.pdf",
		Document: bytes.NewReader(doc), Anchors: []Anchor{NewAnchor("doc.pdf.asc", oldSig)},
		Time: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil || !IsEnvelope(raw) {
		t.Fatalf("marshal: %v", err)
	}
	back, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	res, err := back.Verify(bytes.NewReader(doc), pub, map[string][]byte{"doc.pdf.asc": oldSig})
	if err != nil || !res.Valid || res.AnchorsChecked != 1 {
		t.Fatalf("verify: %+v %v", res, err)
	}
	// Changed document, changed anchor, or tampered metadata all fail.
	if res, _ := back.Verify(strings.NewReader("other"), pub, nil); res.Valid {
		t.Fatal("other document verified")
	}
	if res, _ := back.Verify(bytes.NewReader(doc), pub, map[string][]byte{"doc.pdf.asc": []byte("forged")}); res.Valid {
		t.Fatal("modified anchor verified")
	}
	back.Signed = "2020-01-01T00:00:00Z"
	if res, _ := back.Verify(bytes.NewReader(doc), pub, nil); res.Valid {
		t.Fatal("tampered signing time verified")
	}
}

func TestEnvelopeWithoutAnchorFiles(t *testing.T) {
	h := Hybrid{}
	pub, priv, _ := h.GenerateKey(rand.Reader)
	env, _ := SignDocument(SignRequest{Scheme: h, KID: "k", Private: priv, Public: pub, Document: strings.NewReader("d"),
		Anchors: []Anchor{NewAnchor("old.sig", []byte("x"))}})
	res, err := env.Verify(strings.NewReader("d"), pub, nil)
	if err != nil || !res.Valid || res.AnchorsChecked != 0 || res.AnchorsUnchecked != 1 {
		t.Fatalf("missing anchor file should verify but report it unchecked: %+v %v", res, err)
	}
}

func TestLookup(t *testing.T) {
	if s, err := Lookup(NameHybrid); err != nil || s.Name() != NameHybrid {
		t.Fatal(err)
	}
	if _, err := Lookup("RSA"); err == nil {
		t.Fatal("unknown scheme accepted")
	}
}

// A classical-only envelope verifies, but the result must say it would not
// survive a quantum attacker, so callers cannot mistake it for evidence
// meant to last.
func TestClassicalEnvelopeIsMarked(t *testing.T) {
	pub, priv, _ := Ed25519{}.GenerateKey(rand.Reader)
	env, _ := SignDocument(SignRequest{Scheme: Ed25519{}, KID: "k", Private: priv, Public: pub, Document: strings.NewReader("d")})
	res, err := env.Verify(strings.NewReader("d"), pub, nil)
	if err != nil || !res.Valid || res.PostQuantum {
		t.Fatalf("classical: %+v %v", res, err)
	}
	hp, hk, _ := Hybrid{}.GenerateKey(rand.Reader)
	env, _ = SignDocument(SignRequest{Scheme: Hybrid{}, KID: "h", Private: hk, Public: hp, Document: strings.NewReader("d")})
	if res, _ := env.Verify(strings.NewReader("d"), hp, nil); !res.Valid || !res.PostQuantum {
		t.Fatalf("hybrid: %+v", res)
	}
}

// QA CRYPTO-5: the statement writes a newline in a name as a space, so an
// attacker could rename the anchor "old sig.asc" to "old\nsig.asc" without
// breaking the signature. The verifier then failed to find the file and still
// reported the signature valid. A renamed anchor must make it INVALID.
func TestRenamedAnchorIsInvalid(t *testing.T) {
	h := Hybrid{}
	pub, priv, _ := h.GenerateKey(rand.Reader)
	env, err := SignDocument(SignRequest{Scheme: h, KID: "k", Private: priv, Public: pub, Name: "doc.txt",
		Document: strings.NewReader("d"), Anchors: []Anchor{NewAnchor("old sig.asc", []byte("classical"))}})
	if err != nil {
		t.Fatal(err)
	}
	env.Anchors[0].Name = "old\nsig.asc"
	res, err := env.Verify(strings.NewReader("d"), pub, map[string][]byte{"old\nsig.asc": []byte("FORGED")})
	if err != nil || res.Valid {
		t.Fatalf("renamed anchor verified: %+v %v", res, err)
	}
	if res, _ := env.Verify(strings.NewReader("d"), pub, nil); res.Valid {
		t.Fatalf("renamed, missing anchor verified: %+v", res)
	}
	env.Anchors[0].Name = "old sig.asc"
	env.Name = "doc\ntxt"
	if res, _ := env.Verify(strings.NewReader("d"), pub, nil); res.Valid {
		t.Fatalf("renamed document verified: %+v", res)
	}
	// Signing refuses a name that the statement cannot carry.
	if _, err := SignDocument(SignRequest{Scheme: h, KID: "k", Private: priv, Public: pub, Document: strings.NewReader("d"),
		Anchors: []Anchor{NewAnchor("a\nb", []byte("x"))}}); err == nil {
		t.Fatal("signed an anchor name with a line break")
	}
}
