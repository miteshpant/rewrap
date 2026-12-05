package rwp

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/miteshpant/rewrap/pkg/kem"
)

func newIdentity(t *testing.T, s kem.Scheme, kid string) (*KEMRecipient, *KEMIdentity) {
	t.Helper()
	pub, priv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &KEMRecipient{Scheme: s, KID: kid, Public: pub}, &KEMIdentity{Scheme: s, KID: kid, Private: priv}
}

func encrypt(t *testing.T, pt []byte, opts EncryptOptions) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Encrypt(&buf, bytes.NewReader(pt), opts); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decrypt(ct []byte, ids ...Unwrapper) ([]byte, *Header, error) {
	var out bytes.Buffer
	h, err := Decrypt(&out, bytes.NewReader(ct), ids...)
	return out.Bytes(), h, err
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func TestRoundTripSizes(t *testing.T) {
	rcpt, id := newIdentity(t, kem.HybridX25519MLKEM768{}, "k1")
	const chunk = 64
	for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk, 5*chunk + 7, 100_000} {
		pt := randBytes(n)
		ct := encrypt(t, pt, EncryptOptions{Policy: "pq-hybrid", Recipients: []Wrapper{rcpt}, ChunkSize: chunk})
		got, h, err := decrypt(ct, id)
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: plaintext mismatch", n)
		}
		if h.Policy != "pq-hybrid" || h.AEAD != AEADAES256GCM || h.Version != 1 {
			t.Fatalf("unexpected header %+v", h)
		}
	}
}

func TestDefaultChunkSize(t *testing.T) {
	rcpt, id := newIdentity(t, kem.X25519{}, "k")
	pt := randBytes(DefaultChunkSize*2 + 3)
	ct := encrypt(t, pt, EncryptOptions{Policy: "p", Recipients: []Wrapper{rcpt}})
	got, h, err := decrypt(ct, id)
	if err != nil || !bytes.Equal(got, pt) || h.ChunkSize != DefaultChunkSize {
		t.Fatalf("err=%v chunk=%d", err, h.ChunkSize)
	}
}

func TestMultipleRecipients(t *testing.T) {
	r1, id1 := newIdentity(t, kem.HybridX25519MLKEM768{}, "a")
	r2, id2 := newIdentity(t, kem.X25519{}, "b")
	_, stranger := newIdentity(t, kem.HybridX25519MLKEM768{}, "c")
	pt := []byte("multi recipient secret")
	ct := encrypt(t, pt, EncryptOptions{Policy: "p", Recipients: []Wrapper{r1, r2}})
	for _, id := range []Unwrapper{id1, id2} {
		got, _, err := decrypt(ct, id)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("recipient failed: %v", err)
		}
	}
	if _, _, err := decrypt(ct, stranger); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("stranger: got %v, want ErrNoIdentity", err)
	}
}

func TestTamperingDetected(t *testing.T) {
	rcpt, id := newIdentity(t, kem.HybridX25519MLKEM768{}, "k")
	pt := randBytes(500)
	ct := encrypt(t, pt, EncryptOptions{Policy: "pq-hybrid", Recipients: []Wrapper{rcpt}, ChunkSize: 128})
	hdrEnd := headerEnd(t, ct)
	// Flip one bit at a selection of positions: magic, header, MAC, body.
	for _, pos := range []int{1, 20, hdrEnd - 5, hdrEnd + 3, len(ct) - 1} {
		bad := bytes.Clone(ct)
		bad[pos] ^= 0x01
		got, _, err := decrypt(bad, id)
		if err == nil {
			t.Fatalf("tamper at %d not detected", pos)
		}
		// No unauthenticated plaintext may be released for header tampering.
		if pos < hdrEnd && len(got) > 0 {
			t.Fatalf("plaintext released despite header tamper at %d", pos)
		}
	}
}

func TestPolicyDowngradeInHeaderDetected(t *testing.T) {
	rcpt, id := newIdentity(t, kem.HybridX25519MLKEM768{}, "k")
	ct := encrypt(t, []byte("x"), EncryptOptions{Policy: "pq-hybrid", Recipients: []Wrapper{rcpt}})
	bad := bytes.Replace(ct, []byte(`"pq-hybrid"`), []byte(`"pq-hybrud"`), 1)
	if _, _, err := decrypt(bad, id); err == nil {
		t.Fatal("edited policy not detected")
	}
}

func TestTruncationDetected(t *testing.T) {
	rcpt, id := newIdentity(t, kem.X25519{}, "k")
	pt := randBytes(1000)
	ct := encrypt(t, pt, EncryptOptions{Policy: "p", Recipients: []Wrapper{rcpt}, ChunkSize: 100})
	// Dropping the final chunk exactly on a chunk boundary must fail.
	chunkCT := 100 + tagSize
	for _, cut := range []int{1, chunkCT, chunkCT + 1} {
		if _, _, err := decrypt(ct[:len(ct)-cut], id); err == nil {
			t.Fatalf("truncation by %d bytes not detected", cut)
		}
	}
	// Appending data must fail too.
	if _, _, err := decrypt(append(bytes.Clone(ct), 0), id); err == nil {
		t.Fatal("trailing data not detected")
	}
}

func TestReadHeaderWithoutKeys(t *testing.T) {
	rcpt, _ := newIdentity(t, kem.HybridX25519MLKEM768{}, "kid-123")
	ct := encrypt(t, []byte("hi"), EncryptOptions{Policy: "pq-hybrid", Recipients: []Wrapper{rcpt}, Meta: map[string]string{"content-type": "text/plain"}})
	h, err := ReadHeader(bytes.NewReader(ct))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Recipients) != 1 || h.Recipients[0].Type != kem.NameHybrid || h.Recipients[0].KID != "kid-123" {
		t.Fatalf("recipients = %+v", h.Recipients)
	}
	if h.Meta["content-type"] != "text/plain" {
		t.Fatalf("meta = %v", h.Meta)
	}
	if !IsRWP(ct) || IsRWP([]byte("-----BEGIN PGP")) {
		t.Fatal("IsRWP wrong")
	}
}

func TestRewrapIsHeaderOnly(t *testing.T) {
	oldR, oldID := newIdentity(t, kem.X25519{}, "legacy")
	newR, newID := newIdentity(t, kem.HybridX25519MLKEM768{}, "pq")
	pt := randBytes(10_000)
	ct := encrypt(t, pt, EncryptOptions{Policy: "legacy-x25519", Recipients: []Wrapper{oldR}, ChunkSize: 1024})

	var out bytes.Buffer
	err := Rewrap(&out, bytes.NewReader(ct), []Unwrapper{oldID}, RewrapOptions{Policy: "pq-hybrid", Recipients: []Wrapper{newR}})
	if err != nil {
		t.Fatal(err)
	}
	re := out.Bytes()

	// The encrypted body must be byte-for-byte identical: only the header changed.
	if !bytes.Equal(ct[headerEnd(t, ct):], re[headerEnd(t, re):]) {
		t.Fatal("rewrap re-encrypted the body")
	}
	got, h, err := decrypt(re, newID)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("new key cannot decrypt: %v", err)
	}
	if h.Policy != "pq-hybrid" || h.Recipients[0].Type != kem.NameHybrid {
		t.Fatalf("header not updated: %+v", h)
	}
	if _, _, err := decrypt(re, oldID); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("old key still works after rewrap: %v", err)
	}
}

func TestRewrapRejectsTamperedInput(t *testing.T) {
	oldR, oldID := newIdentity(t, kem.X25519{}, "legacy")
	newR, _ := newIdentity(t, kem.HybridX25519MLKEM768{}, "pq")
	ct := encrypt(t, []byte("data"), EncryptOptions{Policy: "a", Recipients: []Wrapper{oldR}})
	bad := bytes.Replace(ct, []byte(`"a"`), []byte(`"b"`), 1)
	err := Rewrap(io.Discard, bytes.NewReader(bad), []Unwrapper{oldID}, RewrapOptions{Policy: "p", Recipients: []Wrapper{newR}})
	if err == nil {
		t.Fatal("rewrap accepted tampered header")
	}
}

func TestEncryptValidation(t *testing.T) {
	if err := Encrypt(io.Discard, bytes.NewReader(nil), EncryptOptions{Policy: "p"}); err == nil {
		t.Fatal("no recipients accepted")
	}
	rcpt, _ := newIdentity(t, kem.X25519{}, "k")
	if err := Encrypt(io.Discard, bytes.NewReader(nil), EncryptOptions{Policy: "p", Recipients: []Wrapper{rcpt}, ChunkSize: MaxChunkSize + 1}); err == nil {
		t.Fatal("oversized chunk accepted")
	}
}

func TestGarbageInput(t *testing.T) {
	_, id := newIdentity(t, kem.X25519{}, "k")
	inputs := [][]byte{nil, []byte("RWP"), []byte("RWP\x01\xff\xff\xff\xff"), []byte("not an rwp file at all")}
	for _, in := range inputs {
		if _, _, err := decrypt(in, id); err == nil {
			t.Fatalf("garbage %q accepted", in)
		}
	}
}

func headerEnd(t *testing.T, ct []byte) int {
	t.Helper()
	n, err := HeaderLength(ct)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type flaky struct{ err error }

func (f flaky) Unwrap(Recipient) ([]byte, error) { return nil, f.err }

// A transient failure (KMS throttling, network) must surface as itself, not
// as "no identity can unwrap this file", which sends operators hunting for
// the wrong key.
func TestTransientUnwrapErrorsSurface(t *testing.T) {
	s := kem.HybridX25519MLKEM768{}
	pub, _, _ := s.GenerateKey(rand.Reader)
	var ct bytes.Buffer
	Encrypt(&ct, bytes.NewReader([]byte("x")), EncryptOptions{Policy: "p", Recipients: []Wrapper{&KEMRecipient{Scheme: s, KID: "k", Public: pub}}})
	throttled := errors.New("kms: HTTP 429: rate exceeded")
	_, err := Decrypt(io.Discard, bytes.NewReader(ct.Bytes()), flaky{throttled})
	if !errors.Is(err, throttled) {
		t.Fatalf("transient error hidden: %v", err)
	}
	if _, err := Decrypt(io.Discard, bytes.NewReader(ct.Bytes()), flaky{ErrNotForMe}); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("not-mine should still be ErrNoIdentity: %v", err)
	}
}
