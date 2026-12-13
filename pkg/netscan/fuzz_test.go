package netscan

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// FuzzKexInit feeds readKexInit what any SSH server the scanner probes may
// send: it must never panic or allocate without bound.
func FuzzKexInit(f *testing.F) {
	body := append([]byte{20}, make([]byte, 16)...)
	for _, l := range []string{"mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com"} {
		body = binary.BigEndian.AppendUint32(body, uint32(len(l)))
		body = append(body, l...)
	}
	pkt := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1))
	pkt = append(pkt, 0)
	f.Add(append(pkt, body...))
	f.Add([]byte{0, 0, 0, 2, 1, 20})
	f.Fuzz(func(t *testing.T, b []byte) {
		readKexInit(bytes.NewReader(b))
	})
}

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"tls://example.com:443", "ssh://[::1]:22", "example.com", "tls://:0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { ParseTarget(s) })
}

// FuzzSSL3Reply feeds what a probed server may answer to the SSL 3.0 hello.
func FuzzSSL3Reply(f *testing.F) {
	hello := []byte{2, 0, 0, 38, 3, 0}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0, 0x00, 0x0a, 0)
	f.Add(append([]byte{0x16, 3, 0, 0, byte(len(hello))}, hello...))
	f.Add([]byte{0x15, 3, 0, 0, 2, 2, 40})
	f.Fuzz(func(t *testing.T, b []byte) { parseSSL3Reply(bytes.NewReader(b)) })
}

// FuzzTrafficLogs: any log content is read without panicking.
func FuzzTrafficLogs(f *testing.F) {
	for _, n := range []string{"ssl.log", "ssh.log", "x509.log", "ssl.json", "decryption.csv", "siem.csv"} {
		if b, err := os.ReadFile("testdata/traffic/" + n); err == nil {
			f.Add(n, b)
		}
	}
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		o := NewObserver()
		o.Read(name, bytes.NewReader(data))
		o.Result("fuzz", scan.Options{})
	})
}
