package scan

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/pem"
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
// base64), PEM keys inside binary files (databases, executables), members
// of archives, and encrypted entries anywhere in a ZIP.
//
// Whatever a limit leaves unread is reported in the result (Skipped) and
// makes its assessment partial: a limit never passes for a clean result.
var (
	MaxDeepSize      int64 = 256 << 20 // whole-file and archive reads stop here
	maxArchiveMember int64 = 64 << 20  // archive members larger than this are not opened
	maxMembers             = 10_000    // members read per archive
	// maxExpand is how many bytes one object may unpack to, all archive
	// levels together, so a compression bomb costs bounded time.
	maxExpand int64 = 1 << 30
	// maxArchiveDepth is how many archive levels are opened
	// (outer.zip!mid.zip!inner.zip).
	maxArchiveDepth = 3
	// MaxBinarySearch is the size up to which binary files are read in
	// full for PEM keys; larger ones are searched in their first 256 KiB.
	MaxBinarySearch int64 = 64 << 20
)

var (
	escapedPEM   = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----(?:\\n|\\r|[A-Za-z0-9+/=])+?-----END [A-Z0-9 ]+-----`)
	base64PEM    = regexp.MustCompile(`LS0tLS1CRUdJTi[A-Za-z0-9+/=]{40,}`) // base64 of "-----BEGIN"
	secretBlocks = map[string]bool{"PRIVATE KEY": true, "RSA PRIVATE KEY": true, "EC PRIVATE KEY": true, "DSA PRIVATE KEY": true,
		"ENCRYPTED PRIVATE KEY": true, "OPENSSH PRIVATE KEY": true, "PGP PRIVATE KEY BLOCK": true}
)

// maxEmbedded bounds how many embedded keys one object reports.
const maxEmbedded = 10_000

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

// embeddedKeys finds private keys inside text or binary data: PEM blocks,
// JSON-escaped PEM ("\n" sequences) and base64-encoded PEM (Kubernetes
// Secrets, environment files). It reads every block, however many come
// first (a CA bundle with hundreds of certificates), in linear time.
func embeddedKeys(text []byte) [][]byte {
	var out [][]byte
	begin, endMark := []byte("-----BEGIN "), []byte("-----END ")
	nextEnd := -1 // offset of the next "-----END " at or after pos, cached
	for pos := 0; len(out) < maxEmbedded; {
		i := bytes.Index(text[pos:], begin)
		if i < 0 {
			break
		}
		i += pos
		eol := bytes.Index(text[i+11:min(len(text), i+11+80)], []byte("-----"))
		if eol < 0 {
			pos = i + 11
			continue
		}
		typ := string(text[i+11 : i+11+eol])
		if nextEnd < i {
			j := bytes.Index(text[i:], endMark)
			if j < 0 {
				break // no block ends after this point
			}
			nextEnd = i + j
		}
		end := []byte("-----END " + typ + "-----")
		if !bytes.HasPrefix(text[nextEnd:], end) {
			pos = i + 11 // a header without its own footer (truncated, or text about PEM)
			continue
		}
		if secretBlocks[typ] {
			out = append(out, dedent(text[i:nextEnd+len(end)]))
		}
		pos = nextEnd + len(end)
	}
	for _, m := range escapedPEM.FindAllSubmatch(text, maxEmbedded) {
		if secretBlocks[string(m[1])] && bytes.Contains(m[0], []byte(`\n`)) {
			out = append(out, bytes.ReplaceAll(bytes.ReplaceAll(m[0], []byte(`\n`), []byte("\n")), []byte(`\r`), nil))
		}
	}
	for _, m := range base64PEM.FindAll(text, maxEmbedded) {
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

// deepScan is the state of one object's deep scan: what its archives have
// unpacked so far, and what was left unread.
type deepScan struct {
	o        Options
	expanded int64
	skipped  []string
	// opened is set when the object is an archive whose members were read.
	opened bool
}

const maxSkipNotes = 20

// skip records something left unread, at where (an archive path inside the
// object, "" for the object itself).
func (d *deepScan) skip(where, format string, args ...any) {
	if len(d.skipped) == maxSkipNotes {
		d.skipped = append(d.skipped, "… more items not read")
	}
	if len(d.skipped) > maxSkipNotes {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if where != "" {
		msg = "!" + where + ": " + msg
	}
	d.skipped = append(d.skipped, msg)
}

// take accounts for n unpacked bytes; false when the object's budget is
// spent.
func (d *deepScan) take(n int64) bool {
	if d.expanded+n > maxExpand {
		return false
	}
	d.expanded += n
	return true
}

func join(where, entry string) string {
	if where == "" {
		return entry
	}
	return where + "!" + entry
}

// deepFindings returns findings beyond the head-based one for an object
// whose full content (up to MaxDeepSize) is data.
func deepFindings(name string, data []byte, primary *Finding, o Options, depth int) []Finding {
	d := &deepScan{o: o}
	return d.findings("", name, data, primary, depth)
}

// Text and binary content is searched in windows, so a file or a gzip
// stream of any size takes bounded memory; windows overlap so a key across
// a boundary is still whole in one of them.
const (
	searchWindow  = 16 << 20
	searchOverlap = 64 << 10
)

func (d *deepScan) findings(where, name string, data []byte, primary *Finding, depth int) []Finding {
	switch isArchive(name, data) {
	case "zip":
		return d.zipMembers(where, name, data, primary, depth)
	case "tgz":
		return d.gunzip(where, name, bytes.NewReader(data), depth)
	case "tar":
		if depth == 0 {
			d.opened = true
		}
		return d.tarMembers(where, name, bytes.NewReader(data), depth)
	}
	return d.keys(name, data, primary, seenKeys(primary, data))
}

// gunzip scans a gzip stream: a tar's members, or the one file it holds.
func (d *deepScan) gunzip(where, name string, r io.Reader, depth int) []Finding {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil
	}
	br := bufio.NewReaderSize(zr, 1024)
	if h, _ := br.Peek(263); len(h) > 262 && string(h[257:262]) == "ustar" {
		if depth == 0 {
			d.opened = true
		}
		return d.tarMembers(where, name, br, depth)
	}
	// A gzip of one file: look at what it holds.
	inner := strings.TrimSuffix(path.Base(name), ".gz")
	if inner == path.Base(name) {
		inner += ".gunzip"
	}
	return d.unpack(where, inner, br, depth)
}

// unpack scans one archive member read from r. One up to maxArchiveMember
// is read whole (and archives in it opened); a larger one has its head
// detected and its content searched window by window, up to MaxDeepSize.
func (d *deepScan) unpack(where, entry string, r io.Reader, depth int) []Finding {
	at := join(where, entry)
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 64<<10)
	}
	b, ok := d.fill(br, maxArchiveMember, 0)
	if !ok {
		d.skip(where, "not unpacked in full: the archive expands to more than %s in all", humanSize(maxExpand))
	}
	if _, err := br.Peek(1); err != nil || !ok {
		return d.member(where, entry, b, depth) // all of it
	}
	var out []Finding
	f := Detect(entry, b[:min(len(b), HeadSize)], d.o)
	if f != nil {
		f.Location = "!" + at
		out = append(out, *f)
	}
	if isArchive(entry, b) != "" {
		d.skip(at, "archive not opened: larger than %s", humanSize(maxArchiveMember))
		return out
	}
	for _, x := range d.stream(at, entry, b, br, f, MaxDeepSize, true) {
		if x.Location == "" {
			x.Location = "!" + at
		}
		out = append(out, x)
	}
	return out
}

// stream searches r for embedded keys window by window, starting with
// first (already read from it), up to limit bytes in all. unpacked says
// whether r's bytes count against the object's unpacking budget.
func (d *deepScan) stream(where, name string, first []byte, r *bufio.Reader, primary *Finding, limit int64, unpacked bool) []Finding {
	seen := seenKeys(primary, first)
	data := first
	total := int64(len(first))
	var out []Finding
	for {
		out = append(out, d.keys(name, data, primary, seen)...)
		if _, err := r.Peek(1); err != nil {
			return out // the end
		}
		if total >= limit {
			d.skip(where, "only the first %s read", humanSize(limit))
			return out
		}
		carry := data[max(0, len(data)-searchOverlap):]
		n := min(int64(searchWindow), limit-total)
		var chunk []byte
		if unpacked {
			var ok bool
			if chunk, ok = d.fill(r, n, n); !ok {
				d.skip(where, "not unpacked in full: the archive expands to more than %s in all", humanSize(maxExpand))
				last := append(append(make([]byte, 0, len(carry)+len(chunk)), carry...), chunk...)
				out = append(out, d.keys(name, last, primary, seen)...)
				return out
			}
		} else {
			chunk, _ = readCapped(r, n, n)
		}
		if len(chunk) == 0 {
			return out
		}
		data = append(append(make([]byte, 0, len(carry)+len(chunk)), carry...), chunk...)
		total += int64(len(chunk))
	}
}

// seenKeys returns the keys the head detector already reported for an
// object, so the deep search does not report them again.
func seenKeys(primary *Finding, data []byte) map[string]bool {
	seen := map[string]bool{}
	if primary != nil && (primary.Format == FormatPrivateKey || primary.Format == FormatSSHKey) {
		head := data[:min(len(data), HeadSize)]
		if dec := decodeBase64(head); dec != nil && primary.base64 {
			head = dec // the head detector decoded a base64 file
		}
		for rest := head; ; {
			b, r := pem.Decode(rest)
			if b == nil {
				break
			}
			seen[string(b.Bytes)] = true
			rest = r
		}
	}
	return seen
}

// keys reports the private keys embedded in data that seen does not hold.
// Keys the head detector already decoded are not reported again, and a key
// in source code adds its algorithm to the code finding instead of a second
// finding: one key, one finding (QA SCAN-8).
func (d *deepScan) keys(name string, data []byte, primary *Finding, seen map[string]bool) []Finding {
	text := isText(data)
	var out []Finding
	for _, k := range embeddedKeys(data) {
		if b, _ := pem.Decode(k); b != nil {
			if seen[string(b.Bytes)] {
				continue
			}
			seen[string(b.Bytes)] = true
		}
		f := Detect("embedded.pem", k, d.o)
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
			primary.finalize(d.o)
			continue
		}
		if text {
			f.note("private key embedded in %s", name)
		} else {
			f.note("private key embedded in binary file %s", name)
		}
		f.label("embedded", "yes")
		out = append(out, *f)
	}
	return out
}

// fill reads up to n bytes of unpacked content, counting them against the
// object's unpacking budget; hint is the expected size, if known. It
// returns fewer bytes only at the end of r, or with ok false when the
// budget is spent.
func (d *deepScan) fill(r io.Reader, n, hint int64) (b []byte, ok bool) {
	room := maxExpand - d.expanded
	want := min(n, room)
	if want <= 0 {
		return nil, false
	}
	b, got := readCapped(r, want, min(hint, want))
	d.expanded += got
	return b, !(got == want && want < n)
}

// readCapped reads up to limit bytes. The buffer never grows past limit, so
// the memory a read takes is bounded by what it may hold (io.ReadAll can
// take twice that).
func readCapped(r io.Reader, limit, hint int64) ([]byte, int64) {
	size := min(limit, max(hint, 64<<10))
	buf := make([]byte, 0, size)
	for {
		if len(buf) == cap(buf) {
			if int64(cap(buf)) >= limit {
				break
			}
			nb := make([]byte, len(buf), min(limit, 2*int64(cap(buf))))
			copy(nb, buf)
			buf = nb
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			break
		}
	}
	return buf, int64(len(buf))
}

// member scans one archive member: its head, then (archives nested up to
// maxArchiveDepth levels, keys further in) its whole content.
func (d *deepScan) member(where, entry string, data []byte, depth int) []Finding {
	at := join(where, entry)
	var out []Finding
	head := data[:min(len(data), HeadSize)]
	f := Detect(entry, head, d.o)
	if f != nil {
		f.Location = "!" + at
		out = append(out, *f)
	}
	if depth+1 >= maxArchiveDepth && isArchive(entry, data) != "" {
		d.skip(at, "archive not opened: more than %d archive levels deep", maxArchiveDepth)
		return out
	}
	for _, x := range d.findings(at, entry, data, f, depth+1) {
		if x.Location == "" {
			x.Location = "!" + at
		}
		out = append(out, x)
	}
	return out
}

func (d *deepScan) zipMembers(where, name string, data []byte, primary *Finding, depth int) []Finding {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if int64(len(data)) >= MaxDeepSize {
			d.skip(where, "ZIP archive not opened: larger than %s", humanSize(MaxDeepSize))
		}
		return nil
	}
	if depth == 0 {
		d.opened = true
	}
	var out []Finding
	var encrypted []string
	budget := false
	for i, f := range zr.File {
		if i >= maxMembers {
			d.skip(where, "only the first %d of %d members read", maxMembers, len(zr.File))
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
		if f.FileInfo().IsDir() {
			continue
		}
		if d.expanded >= maxExpand {
			if !budget {
				budget = true
				d.skip(where, "not every member unpacked: the archive expands to more than %s in all", humanSize(maxExpand))
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		if int64(f.UncompressedSize64) > maxArchiveMember {
			out = append(out, d.unpack(where, f.Name, rc, depth)...)
			rc.Close()
			continue
		}
		b, ok := d.fill(rc, maxArchiveMember, int64(f.UncompressedSize64))
		rc.Close()
		if !ok {
			budget = true
			d.skip(where, "not every member unpacked: the archive expands to more than %s in all", humanSize(maxExpand))
			continue
		}
		out = append(out, d.member(where, f.Name, b, depth)...)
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
		if where != "" {
			f.Location = "!" + where
		}
		out = append(out, *f.finalize(d.o))
	}
	return out
}

func (d *deepScan) tarMembers(where, name string, r io.Reader, depth int) []Finding {
	tr := tar.NewReader(r)
	var out []Finding
	for i := 0; ; i++ {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if i >= maxMembers {
			d.skip(where, "only the first %d members read", maxMembers)
			break
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		entry := strings.TrimPrefix(h.Name, "./")
		if d.expanded >= maxExpand {
			d.skip(where, "not every member unpacked: the archive expands to more than %s in all", humanSize(maxExpand))
			break
		}
		if h.Size > maxArchiveMember {
			out = append(out, d.unpack(where, entry, tr, depth)...)
			continue
		}
		b, ok := d.fill(tr, maxArchiveMember, h.Size)
		if !ok {
			d.skip(where, "not every member unpacked: the archive expands to more than %s in all", humanSize(maxExpand))
			break
		}
		out = append(out, d.member(where, entry, b, depth)...)
	}
	return out
}

// humanSize writes a byte limit as people say it: 64 MiB, 1 GiB.
func humanSize(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", n>>30)
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}
