package scan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// Deep scanning finds what a look at the first bytes of a file misses: keys
// further into text files, keys embedded in JSON and YAML (escaped or
// base64), members of archives, and encrypted entries anywhere in a ZIP.
var (
	MaxDeepSize      int64 = 256 << 20 // whole-file and archive reads stop here
	maxArchiveMember int64 = 64 << 20
	maxMembers             = 10_000
)

var (
	escapedPEM   = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----(?:\\n|\\r|[A-Za-z0-9+/=])+?-----END [A-Z0-9 ]+-----`)
	base64PEM    = regexp.MustCompile(`LS0tLS1CRUdJTi[A-Za-z0-9+/=]{40,}`) // base64 of "-----BEGIN"
	secretBlocks = map[string]bool{"PRIVATE KEY": true, "RSA PRIVATE KEY": true, "EC PRIVATE KEY": true, "DSA PRIVATE KEY": true,
		"ENCRYPTED PRIVATE KEY": true, "OPENSSH PRIVATE KEY": true, "PGP PRIVATE KEY BLOCK": true}
)

// isText reports whether data looks like text (no NUL bytes up front).
func isText(data []byte) bool {
	return !bytes.Contains(data[:min(len(data), 8192)], []byte{0})
}

// isArchive reports the archive kind of data, or "".
// Detection is by content, never by name: a ZIP named .jar or .docx and a
// gzip with no extension are opened too (QA SCAN-13).
func isArchive(_ string, data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return "zip"
	case len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b:
		return "tgz"
	case len(data) > 262 && string(data[257:262]) == "ustar":
		return "tar"
	}
	return ""
}

// embeddedKeys finds private keys inside text: PEM blocks, JSON-escaped PEM
// ("\n" sequences) and base64-encoded PEM (Kubernetes Secrets, env files).
func embeddedKeys(text []byte) [][]byte {
	var out [][]byte
	// PEM blocks: "-----BEGIN <type>-----" ... "-----END <type>-----".
	rest := text
	for n := 0; n < 50; n++ {
		i := bytes.Index(rest, []byte("-----BEGIN "))
		if i < 0 {
			break
		}
		rest = rest[i:]
		eol := bytes.Index(rest[11:], []byte("-----"))
		if eol < 0 {
			break
		}
		typ := string(rest[11 : 11+eol])
		end := []byte("-----END " + typ + "-----")
		j := bytes.Index(rest[:min(len(rest), 64<<10)], end)
		if j < 0 {
			rest = rest[11:]
			continue
		}
		if secretBlocks[typ] {
			out = append(out, dedent(rest[:j+len(end)]))
		}
		rest = rest[j+len(end):]
	}
	for _, m := range escapedPEM.FindAllSubmatch(text, 50) {
		if secretBlocks[string(m[1])] && bytes.Contains(m[0], []byte(`\n`)) {
			out = append(out, bytes.ReplaceAll(bytes.ReplaceAll(m[0], []byte(`\n`), []byte("\n")), []byte(`\r`), nil))
		}
	}
	for _, m := range base64PEM.FindAll(text, 50) {
		dec, err := base64.StdEncoding.DecodeString(string(m))
		if err != nil {
			dec, err = base64.StdEncoding.DecodeString(string(m[:len(m)/4*4]))
		}
		if err == nil {
			out = append(out, embeddedKeys(dec)...)
		}
	}
	return out
}

// dedent removes the indentation of a PEM block embedded in YAML or code,
// where every line after the first is indented.
func dedent(block []byte) []byte {
	lines := bytes.Split(block, []byte("\n"))
	for i := range lines {
		lines[i] = bytes.TrimLeft(lines[i], " \t")
	}
	return bytes.Join(lines, []byte("\n"))
}

// deepFindings returns findings beyond the head-based one for an object
// whose full content (up to MaxDeepSize) is data.
func deepFindings(name string, data []byte, primary *Finding, o Options, depth int) []Finding {
	var out []Finding
	switch isArchive(name, data) {
	case "zip":
		out = append(out, zipMembers(name, data, primary, o, depth)...)
		return out
	case "tgz":
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		b, _ := io.ReadAll(io.LimitReader(zr, MaxDeepSize))
		if len(b) > 262 && string(b[257:262]) == "ustar" {
			return tarMembers(name, b, o, depth)
		}
		// A gzip of one file: look at what it holds.
		inner := strings.TrimSuffix(path.Base(name), ".gz")
		if inner == path.Base(name) {
			inner += ".gunzip"
		}
		return member(name, inner, b, o, depth)
	case "tar":
		return tarMembers(name, data, o, depth)
	}
	if !isText(data) {
		return nil
	}
	// Keys the head detector already decoded are not reported again, and
	// a key in source code adds its algorithm to the code finding instead
	// of a second finding: one key, one finding (QA SCAN-8).
	seen := map[string]bool{}
	if primary != nil && (primary.Format == FormatPrivateKey || primary.Format == FormatSSHKey) {
		for rest := data[:min(len(data), HeadSize)]; ; {
			b, r := pem.Decode(rest)
			if b == nil {
				break
			}
			seen[string(b.Bytes)] = true
			rest = r
		}
	}
	for _, k := range embeddedKeys(data) {
		if b, _ := pem.Decode(k); b != nil {
			if seen[string(b.Bytes)] {
				continue
			}
			seen[string(b.Bytes)] = true
		}
		f := Detect("embedded.pem", k, o)
		if f == nil {
			continue
		}
		if primary != nil && primary.Format == FormatCode {
			for _, a := range f.Algorithms {
				if !slices.ContainsFunc(primary.Algorithms, func(x algo.Info) bool { return x.Name == a.Name }) {
					primary.addInfo(a)
				}
			}
			primary.minRisk = max(primary.minRisk, f.minRisk)
			primary.finalize(o)
			continue
		}
		f.note("private key embedded in %s", name)
		f.label("embedded", "yes")
		out = append(out, *f)
	}
	return out
}

func member(archive, entry string, data []byte, o Options, depth int) []Finding {
	loc := archive + "!" + entry
	var out []Finding
	head := data[:min(len(data), HeadSize)]
	f := Detect(entry, head, o)
	if f != nil {
		f.Location = loc
		out = append(out, *f)
	}
	if depth < 2 {
		for _, x := range deepFindings(entry, data, f, o, depth+1) {
			if x.Location == "" || !strings.Contains(x.Location, "!") {
				x.Location = loc
			} else {
				x.Location = archive + "!" + x.Location
			}
			out = append(out, x)
		}
	}
	return out
}

func zipMembers(name string, data []byte, primary *Finding, o Options, depth int) []Finding {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []Finding
	var encrypted []string
	for i, f := range zr.File {
		if i >= maxMembers {
			break
		}
		if f.Flags&0x1 != 0 {
			kind := "ZipCrypto"
			if f.Method == 99 {
				kind = "WinZip AES"
				switch zipAESStrength(f.Extra) {
				case 1:
					kind = "WinZip AES-128"
				case 2:
					kind = "WinZip AES-192"
				case 3:
					kind = "WinZip AES-256"
				}
			}
			encrypted = append(encrypted, fmt.Sprintf("%s (%s)", f.Name, kind))
			continue
		}
		if f.FileInfo().IsDir() || int64(f.UncompressedSize64) > maxArchiveMember {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxArchiveMember))
		rc.Close()
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			continue
		}
		out = append(out, member(name, f.Name, b, o, depth)...)
	}
	// Encrypted entries anywhere in the archive (the head detector only sees
	// the first local header).
	if len(encrypted) > 0 && (primary == nil || primary.Format != FormatZip) {
		f := &Finding{Format: FormatZip, Migrate: MigrateWithKey}
		for _, e := range encrypted {
			switch {
			case strings.HasSuffix(e, "(ZipCrypto)"):
				f.add("ZipCrypto")
			case strings.HasSuffix(e, "(WinZip AES)"):
				f.add("WinZip AES")
			default:
				f.add(e[strings.LastIndex(e, "(")+1 : len(e)-1])
			}
		}
		f.note("encrypted entries: %s", strings.Join(encrypted[:min(len(encrypted), 10)], ", "))
		out = append(out, *f.finalize(o))
	}
	return out
}

func tarMembers(name string, data []byte, o Options, depth int) []Finding {
	tr := tar.NewReader(bytes.NewReader(data))
	var out []Finding
	for i := 0; i < maxMembers; i++ {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Typeflag != tar.TypeReg || h.Size > maxArchiveMember {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxArchiveMember))
		if err != nil {
			continue
		}
		out = append(out, member(name, strings.TrimPrefix(h.Name, "./"), b, o, depth)...)
	}
	return out
}
