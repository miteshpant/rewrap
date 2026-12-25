package netscan

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// ssl3Suites are the cipher suites SSL 3.0 servers commonly accept.
var ssl3Suites = []uint16{
	0x000a, 0x0016, 0x0013, // 3DES (RSA, DHE-RSA, DHE-DSS)
	0x002f, 0x0035, 0x0033, 0x0039, // AES (some SSL 3.0 stacks offer them)
	0x0005, 0x0004, // RC4
	0x0009, 0x0015, // DES
}

// ssl3Hello is an SSL 3.0 ClientHello: Go's TLS stack cannot speak SSL 3.0,
// so the probe writes the record by hand and reads only the reply's header.
func ssl3Hello() []byte {
	body := []byte{3, 0}
	random := make([]byte, 32)
	rand.Read(random)
	body = append(body, random...)
	body = append(body, 0) // no session ID
	body = append(body, byte(2*len(ssl3Suites)>>8), byte(2*len(ssl3Suites)))
	for _, s := range ssl3Suites {
		body = append(body, byte(s>>8), byte(s))
	}
	body = append(body, 1, 0) // null compression
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 0, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// ssl3Reply sends an SSL 3.0 ClientHello and returns the cipher suite of a
// ServerHello that accepts SSL 3.0, or ok=false. err is set when the
// server could not be reached or did not answer in time, so the caller can
// tell "refused" from "not known".
func ssl3Reply(ctx context.Context, t Target) (suite uint16, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	c, err := dial(ctx, t)
	if err != nil {
		return 0, false, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(Timeout))
	if _, err := c.Write(ssl3Hello()); err != nil {
		return 0, false, err
	}
	rr := &errReader{r: c}
	suite, ok = parseSSL3Reply(rr)
	if !ok && rr.err != nil && rr.err != io.EOF {
		return 0, false, rr.err
	}
	return suite, ok, nil
}

// errReader remembers the first read error.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(b []byte) (int, error) {
	n, err := e.r.Read(b)
	if err != nil && e.err == nil {
		e.err = err
	}
	return n, err
}

// parseSSL3Reply reads a server's first record and returns the cipher suite
// of a ServerHello that accepts SSL 3.0: record header, then the
// ServerHello's type, length, version, random, session ID and suite.
func parseSSL3Reply(r io.Reader) (suite uint16, ok bool) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil || hdr[0] != 0x16 || hdr[1] != 3 || hdr[2] != 0 {
		return 0, false
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n < 39 || n > 1<<14 {
		return 0, false
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil || b[0] != 2 || b[4] != 3 || b[5] != 0 {
		return 0, false
	}
	sid := int(b[38])
	if 39+sid+2 > len(b) {
		return 0, false
	}
	return uint16(b[39+sid])<<8 | uint16(b[40+sid]), true
}

func supportsSSL3(ctx context.Context, t Target) bool {
	_, ok, _ := ssl3Reply(ctx, t)
	return ok
}

// ssl3OnlyFinding reports a server that refused every TLS handshake but
// accepts SSL 3.0.
func ssl3OnlyFinding(t Target, suite uint16, o scan.Options) *scan.Finding {
	name := fmt.Sprintf("0x%04x", suite)
	sym := ""
	switch suite {
	case 0x000a, 0x0016, 0x0013:
		sym = "3DES"
	case 0x0005, 0x0004:
		sym = "RC4"
	case 0x0009, 0x0015:
		sym = "DES-CBC"
	case 0x002f, 0x0033:
		sym = "AES-128-CBC"
	case 0x0035, 0x0039:
		sym = "AES-256-CBC"
	}
	f := &scan.Finding{Location: t.String(), Format: FormatTLS, Migrate: scan.MigrateManual, Labels: map[string]string{
		"version": "SSL 3.0", "cipher": name, "legacy_versions": "yes", "key_exchange": "RSA or DHE (SSL 3.0)", "pq_key_exchange": "no",
	}}
	f.Algorithms = append(f.Algorithms, algo.Classify("SSL 3.0"), algo.Classify("RSA"))
	if sym != "" {
		f.Algorithms = append(f.Algorithms, algo.Classify(sym))
	}
	f.Detail = fmt.Sprintf("SSL 3.0 only (cipher suite %s): refuses TLS 1.0 and later; SSL 3.0 is broken (POODLE, RFC 7568)", name)
	return f.Finalize(o)
}
