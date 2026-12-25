// Package agex provides the age pieces of Rewrap's standards-first
// migration: post-quantum hybrid identities (ML-KEM-768 + X25519, "age1pq1"
// recipients), detection of post-quantum files, and helpers that refuse
// classical recipients. It wraps filippo.io/age.
package agex

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const header = "age-encryption.org/v1\n"

// GenerateIdentity creates a post-quantum hybrid age identity.
func GenerateIdentity() (*age.HybridIdentity, error) { return age.GenerateHybridIdentity() }

// ParseIdentities reads an identity file (any age identity type; comments
// and blank lines ignored).
func ParseIdentities(r io.Reader) ([]age.Identity, error) {
	return age.ParseIdentities(r)
}

// ParseIdentitiesFile reads identities from a file.
func ParseIdentitiesFile(path string) ([]age.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ids, err := ParseIdentities(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ids, nil
}

// ParseRecipients reads "age1pq1..." recipients, one per line. Classical
// recipients are refused.
func ParseRecipients(r io.Reader) ([]age.Recipient, error) {
	var out []age.Recipient
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "age1pq1") {
			return nil, fmt.Errorf("age: recipient %.12s… is not post-quantum (use an age1pq1 recipient; create one with `rewrap age keygen`)", line)
		}
		rc, err := age.ParseHybridRecipient(line)
		if err != nil {
			return nil, err
		}
		out = append(out, rc)
	}
	return out, sc.Err()
}

// ParseRecipient parses one recipient string or, if it names a file, the
// recipients in that file.
func ParseRecipient(s string) ([]age.Recipient, error) {
	if !strings.HasPrefix(s, "age1") {
		f, err := os.Open(s)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return ParseRecipients(f)
	}
	return ParseRecipients(strings.NewReader(s))
}

func unarmor(data []byte) []byte {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte(armor.Header)) {
		return data
	}
	b, err := io.ReadAll(armor.NewReader(bytes.NewReader(bytes.TrimSpace(data))))
	if err != nil && len(b) == 0 {
		return nil
	}
	return b
}

// RecipientCount counts the recipient stanzas in an age file's header
// (binary or armored), passphrase stanzas included.
func RecipientCount(data []byte) int {
	data = unarmor(data)
	n := 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("---")) {
			break
		}
		if bytes.HasPrefix(line, []byte("-> ")) {
			n++
		}
	}
	return n
}

// IsPassphrase reports whether an age file (binary or armored) is
// encrypted to a passphrase (an scrypt stanza) rather than to recipient
// keys.
func IsPassphrase(data []byte) bool {
	data = unarmor(data)
	if !bytes.HasPrefix(data, []byte(header)) {
		return false
	}
	for _, line := range strings.Split(string(data[len(header):]), "\n") {
		if strings.HasPrefix(line, "---") {
			return false
		}
		if f := strings.Fields(strings.TrimPrefix(line, "-> ")); strings.HasPrefix(line, "-> ") && len(f) > 0 && f[0] == "scrypt" {
			return true
		}
	}
	return false
}

// IsPostQuantum reports whether every recipient stanza of an age file
// (binary or armored) is the ML-KEM-768 + X25519 hybrid. Passphrase (scrypt)
// files are not recipient-key files and report false.
func IsPostQuantum(data []byte) bool {
	data = unarmor(data)
	if !bytes.HasPrefix(data, []byte(header)) {
		return false
	}
	seen := 0
	for _, line := range strings.Split(string(data[len(header):]), "\n") {
		if strings.HasPrefix(line, "---") {
			return seen > 0
		}
		if !strings.HasPrefix(line, "-> ") {
			continue
		}
		f := strings.Fields(line[3:])
		if len(f) == 0 || f[0] != "mlkem768x25519" {
			return false
		}
		seen++
	}
	return false
}

// Encrypt encrypts src to recipients (armored when asked).
func Encrypt(dst io.Writer, src io.Reader, recipients []age.Recipient, armored bool) error {
	out := dst
	var aw io.WriteCloser
	if armored {
		aw = armor.NewWriter(dst)
		out = aw
	}
	w, err := age.Encrypt(out, recipients...)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, src); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if aw != nil {
		return aw.Close()
	}
	return nil
}

// Decrypt opens a binary or armored age file. Read the result fully: the
// final chunk is authenticated at the end.
func Decrypt(src io.Reader, ids []age.Identity) (io.Reader, error) {
	br := bufio.NewReader(src)
	var in io.Reader = br
	if peek, _ := br.Peek(len(armor.Header)); string(peek) == armor.Header {
		in = armor.NewReader(br)
	}
	return age.Decrypt(in, ids...)
}

// IsArmored reports whether data starts with the age armor header.
func IsArmored(data []byte) bool { return bytes.HasPrefix(bytes.TrimSpace(data), []byte(armor.Header)) }
