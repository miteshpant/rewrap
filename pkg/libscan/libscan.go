// Package libscan finds cryptographic libraries inside software you run but
// do not write: executables, shared libraries, Java archives, unpacked
// container filesystems and `docker save` images. Each finding names the
// library and version, what it can do for post-quantum cryptography (from
// the capability matrix), the evidence it was found by, and a confidence.
//
// Version-based detection can be wrong for builds with backported patches;
// findings therefore always carry their evidence.
package libscan

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
	"github.com/miteshpant/rewrap/pkg/store"
)

// FormatLibrary is the finding format for cryptographic libraries.
const FormatLibrary = "Cryptographic library"

// Options tune a scan.
type Options struct {
	MaxFileSize int64     // files larger than this are skipped (default 512 MiB)
	Now         time.Time // for support end dates (default: now)
}

func (o Options) withDefaults() Options {
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = 512 << 20
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	return o
}

var (
	// "OpenSSL 3.0.13 30 Jan 2024", and distribution builds such as
	// "OpenSSL 3.0.9-fips 30 May 2023" or "OpenSSL 1.1.1k  FIPS 25 Mar 2021",
	// and Node.js's "OpenSSL 3.0.13+quic 30 Jan 2024".
	opensslRe = regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]?)(?:[-+][A-Za-z0-9.]+)*(?:\s+FIPS)?\s+\d{1,2} [A-Z][a-z]{2} \d{4}`)
	// Other TLS libraries: found and reported, though not (yet) in the
	// capability matrix.
	otherTLS = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"LibreSSL", regexp.MustCompile(`LibreSSL (\d+\.\d+\.\d+)`)},
		{"BoringSSL", regexp.MustCompile(`BoringSSL()`)},
		{"wolfSSL", regexp.MustCompile(`wolfSSL (\d+\.\d+\.\d+)`)},
		{"GnuTLS", regexp.MustCompile(`GnuTLS (\d+\.\d+\.\d+)`)},
		{"mbed TLS", regexp.MustCompile(`[Mm]bed ?TLS (\d+\.\d+\.\d+)`)},
	}
	javaRe   = regexp.MustCompile(`(?m)^JAVA_VERSION="([0-9][0-9._+-]*)"`)
	bcNameRe = regexp.MustCompile(`bcprov-[a-z0-9]+-(\d+\.\d+(?:\.\d+)?)\.jar$`)
)

func isExecutable(data []byte) bool {
	switch {
	case bytes.HasPrefix(data, []byte("\x7fELF")),
		bytes.HasPrefix(data, []byte("MZ")),
		bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}), // Mach-O 64
		bytes.HasPrefix(data, []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(data, []byte{0xca, 0xfe, 0xba, 0xbe}): // Mach-O universal
		return true
	}
	return false
}

// Candidate reports whether a file name could hold a library worth reading
// (used to avoid reading every file of a large filesystem in full).
func Candidate(name string, size int64, mode fs.FileMode) bool {
	base := path.Base(filepath.ToSlash(name))
	switch {
	case strings.HasSuffix(base, ".jar"), strings.HasSuffix(base, ".war"), strings.HasSuffix(base, ".ear"),
		strings.Contains(base, ".so"), strings.HasSuffix(base, ".dll"), strings.HasSuffix(base, ".dylib"),
		strings.HasSuffix(base, ".exe"), base == "release":
		return true
	}
	return mode&0o111 != 0 && size > 1024
}

func finding(loc, library, evidence, confidence string, c capability) scan.Finding {
	return scan.Finding{
		Location: loc, Format: FormatLibrary, Risk: c.risk, QuantumVulnerable: c.qv,
		Detail: library + ": " + c.capability, Advice: c.advice, Migrate: scan.MigrateManual,
		Algorithms: []algo.Info{{Name: "TLS and key exchange via " + library, Kind: algo.Protocol, QuantumVulnerable: c.qv, Risk: c.risk, Advice: c.advice}},
		Labels: map[string]string{"library": library, "capability": c.capability, "evidence": evidence, "confidence": confidence,
			"matrix_verified": MatrixVerified},
	}
}

// Inspect examines one file's content.
func Inspect(name string, data []byte, o Options) []scan.Finding {
	o = o.withDefaults()
	base := path.Base(filepath.ToSlash(name))
	if base == "release" {
		if m := javaRe.FindSubmatch(data); m != nil {
			v := string(m[1])
			return []scan.Finding{finding(name, "Java "+v, `JAVA_VERSION="`+v+`" in the JDK release file`, "high", javaCapability(v))}
		}
		return nil
	}
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return inspectJar(name, data)
	}
	if !isExecutable(data) {
		return nil
	}
	var out []scan.Finding
	if bi, err := buildinfo.Read(bytes.NewReader(data)); err == nil {
		out = append(out, finding(name, "Go "+strings.TrimPrefix(bi.GoVersion, "go"), "Go build information ("+bi.GoVersion+")", "high", goCapability(bi.GoVersion)))
		// crypto/tls never uses OpenSSL, but cgo programs can link it too:
		// keep looking.
	}
	if m := opensslRe.FindSubmatch(data); m != nil {
		v := string(m[1])
		c := opensslCapability(v, o.Now)
		if c.risk == algo.RiskCritical && systemLibrary(name) {
			// Distributions keep patching their packaged OpenSSL after upstream
			// support ends; the version string does not show it.
			c.risk = algo.RiskHigh
			c.advice = "Upstream support for this OpenSSL series has ended, but this copy looks like a Linux distribution package: the distribution may still ship security fixes, so check its support status. Either way it has no post-quantum algorithms: move to a release with OpenSSL 3.5 or later."
		}
		lib := "OpenSSL " + v
		if !strings.HasPrefix(base, "libcrypto") && !strings.HasPrefix(base, "libssl") && !strings.HasPrefix(base, "openssl") {
			lib += " (built against or statically linked)"
		}
		out = append(out, finding(name, lib, "version string \""+string(m[0])+"\"", "medium", c))
	}
	for _, l := range otherTLS {
		if m := l.re.FindSubmatch(data); m != nil {
			lib := l.name
			if len(m) > 1 && len(m[1]) > 0 {
				lib += " " + string(m[1])
			}
			v := ""
			if len(m) > 1 {
				v = string(m[1])
			}
			var c capability
			switch {
			case l.name == "wolfSSL" && v != "":
				c = wolfSSLCapability(v)
			case l.name == "mbed TLS":
				c = mbedTLSCapability(v)
			default:
				c = capability{algo.RiskMedium, false, "not in the capability matrix: post-quantum support unknown",
					"Check this library version's post-quantum support (hybrid ML-KEM key exchange) in its release notes, or replace it with one that has it."}
			}
			out = append(out, finding(name, lib, "string \""+string(m[0])+"\"", "low", c))
		}
	}
	return out
}

// systemLibrary reports whether a path is in a distribution's library or
// binary directories (as opposed to a copy bundled with an application).
func systemLibrary(name string) bool {
	p := "/" + strings.TrimPrefix(filepath.ToSlash(name), "/")
	for _, d := range []string{"/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"} {
		if strings.Contains(p, d) && !strings.Contains(p, "/opt/") && !strings.Contains(p, "/node_modules/") && !strings.Contains(p, "/site-packages/") {
			return true
		}
	}
	return false
}

func inspectJar(name string, data []byte) []scan.Finding {
	return inspectJarDepth(name, data, 0)
}

const maxNestedJar = 256 << 20

func inspectJarDepth(name string, data []byte, depth int) []scan.Finding {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	// Fat jars (Spring Boot BOOT-INF/lib, WEB-INF/lib in wars) carry their
	// dependencies as nested jars.
	var nested []scan.Finding
	if depth < 2 {
		for _, f := range zr.File {
			if strings.HasSuffix(f.Name, ".jar") && f.UncompressedSize64 < maxNestedJar {
				rc, err := f.Open()
				if err != nil {
					continue
				}
				b, err := io.ReadAll(io.LimitReader(rc, maxNestedJar))
				rc.Close()
				if err == nil {
					nested = append(nested, inspectJarDepth(name+"!"+f.Name, b, depth+1)...)
				}
			}
		}
	}
	hasBC := false
	var bcVersion, evidence string
	for _, f := range zr.File {
		switch {
		case strings.HasPrefix(f.Name, "org/bouncycastle/"):
			hasBC = true
		case strings.HasPrefix(f.Name, "META-INF/maven/org.bouncycastle/") && strings.HasSuffix(f.Name, "/pom.properties") && bcVersion == "":
			if v := readProp(f, "version="); v != "" {
				bcVersion, evidence = v, f.Name
			}
		}
	}
	if !hasBC {
		return nested
	}
	if bcVersion == "" {
		for _, f := range zr.File {
			if f.Name == "META-INF/MANIFEST.MF" {
				if v := readProp(f, "Bundle-Version: "); v != "" {
					bcVersion, evidence = strings.TrimSuffix(v, ".0"), "Bundle-Version in META-INF/MANIFEST.MF"
				}
			}
		}
	}
	if bcVersion == "" {
		if m := bcNameRe.FindStringSubmatch(path.Base(name)); m != nil {
			bcVersion, evidence = m[1], "file name"
		}
	}
	if bcVersion == "" {
		c := capability{algo.RiskMedium, true, "Bouncy Castle of unknown version", "Find the Bouncy Castle version; 1.79 or later has ML-KEM and ML-DSA."}
		return append(nested, finding(name, "Bouncy Castle (unknown version)", "org/bouncycastle classes", "low", c))
	}
	return append(nested, finding(name, "Bouncy Castle "+bcVersion, evidence, "high", bouncyCastleCapability(bcVersion)))
}

func readProp(f *zip.File, prefix string) string {
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	defer rc.Close()
	sc := bufio.NewScanner(io.LimitReader(rc, 1<<20))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

// Scan inspects a directory (for example an unpacked container root
// filesystem), a tar archive (`docker save` output or a single layer, plain
// or gzip-compressed), or a single file.
func Scan(ctx context.Context, target string, o Options) (*scan.Result, error) {
	o = o.withDefaults()
	res := &scan.Result{Tool: "rewrap", Version: scan.ToolVersion, Source: target, Started: time.Now().UTC()}
	add := func(fs []scan.Finding) { res.Findings = append(res.Findings, fs...) }
	st, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() && !st.Mode().IsRegular() {
		return nil, fmt.Errorf("libscan: %s is not a regular file or directory", target)
	}
	switch {
	case st.IsDir():
		err = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				res.ErrorList = append(res.ErrorList, err.Error())
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil || !Candidate(p, info.Size(), info.Mode()) || info.Size() > o.MaxFileSize {
				return nil
			}
			res.Summary.Objects++
			data, err := readRegular(p, o.MaxFileSize)
			if err != nil {
				res.ErrorList = append(res.ErrorList, err.Error())
				return nil
			}
			add(Inspect(p, data, o))
			return nil
		})
	default:
		f, ferr := store.OpenRegular(target)
		if ferr != nil {
			return nil, ferr
		}
		defer f.Close()
		head := make([]byte, 512)
		n, _ := io.ReadFull(f, head)
		f.Seek(0, io.SeekStart)
		if isTar(head[:n]) || isGzip(head[:n]) {
			err = scanArchive(ctx, f, target, "", o, res, 0)
		} else if st.Size() <= o.MaxFileSize {
			data, rerr := io.ReadAll(io.LimitReader(f, o.MaxFileSize))
			if rerr != nil {
				return nil, rerr
			}
			res.Summary.Objects++
			add(Inspect(target, data, o))
		}
	}
	if err != nil {
		return nil, err
	}
	finish(res)
	return res, nil
}

func readRegular(p string, max int64) ([]byte, error) {
	f, err := store.OpenRegular(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

func isTar(b []byte) bool  { return len(b) >= 262 && string(b[257:262]) == "ustar" }
func isGzip(b []byte) bool { return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b }

type manifestEntry struct {
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

// layerResult is what one image layer holds: its findings, every path it
// writes (a file in a higher layer replaces the same path below), and its
// whiteouts (.wh.NAME deletes NAME below; .wh..wh..opq empties a directory).
type layerResult struct {
	name      string
	findings  []scan.Finding
	paths     map[string]bool
	whiteouts []string
	opaque    []string
}

// hides reports whether this (higher) layer deletes or replaces path.
func (l *layerResult) hides(path string) bool {
	if l.paths[path] {
		return true
	}
	for _, w := range l.whiteouts {
		if path == w || strings.HasPrefix(path, w+"/") {
			return true
		}
	}
	for _, d := range l.opaque {
		if d == "" || strings.HasPrefix(path, d+"/") {
			return true
		}
	}
	return false
}

func cleanPath(name string) string {
	return strings.TrimSuffix(strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(name, "./")), "/"), "/")
}

// zstd frame magic: OCI layers may be zstd-compressed.
func isZstd(b []byte) bool {
	return len(b) >= 4 && b[0] == 0x28 && b[1] == 0xb5 && b[2] == 0x2f && b[3] == 0xfd
}

// scanArchive walks a tar stream (a `docker save` image, a layer or a root
// filesystem). Image layers are streamed, whatever their size, and merged
// in the manifest's order, so a file a later layer deletes or replaces is
// not reported.
func scanArchive(ctx context.Context, r io.Reader, outer, prefix string, o Options, res *scan.Result, depth int) error {
	br := bufio.NewReaderSize(r, 1<<16)
	if peek, _ := br.Peek(4); isGzip(peek) {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer zr.Close()
		br = bufio.NewReaderSize(zr, 1<<16)
	} else if isZstd(peek) {
		return errors.New("zstd-compressed archive: not supported; decompress it first (zstd -d)")
	}
	tr := tar.NewReader(br)
	var image string
	var order []string
	var layers []*layerResult
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := strings.TrimPrefix(h.Name, "./")
		if depth == 0 && name == "manifest.json" {
			var m []manifestEntry
			if json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&m) == nil && len(m) > 0 {
				if len(m[0].RepoTags) > 0 {
					image = m[0].RepoTags[0]
				}
				order = m[0].Layers
			}
			continue
		}
		layer := depth == 0 && (strings.HasSuffix(name, ".tar") || strings.HasSuffix(name, ".tar.gz") || strings.HasPrefix(name, "blobs/"))
		if layer {
			lb := bufio.NewReaderSize(tr, 1<<16)
			peek, _ := lb.Peek(512)
			switch {
			case isTar(peek) || isGzip(peek):
				l, err := scanLayer(ctx, lb, outer, name, o, res)
				if err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					res.ErrorList = append(res.ErrorList, fmt.Sprintf("%s: layer %s: %v", outer, name, err))
				}
				if l != nil {
					layers = append(layers, l)
				}
				continue
			case isZstd(peek):
				res.ErrorList = append(res.ErrorList, fmt.Sprintf("%s: layer %s is zstd-compressed and was not scanned; decompress the image (for example re-export it with gzip layers) and scan again", outer, name))
				continue
			}
			// Not an archive: read it like any other file, as before.
			if h.Size > o.MaxFileSize {
				continue
			}
			data, err := io.ReadAll(lb)
			if err != nil {
				return err
			}
			res.Summary.Objects++
			for _, f := range Inspect(name, data, o) {
				f.Location = outer + "!" + prefix + name
				res.Findings = append(res.Findings, f)
			}
			continue
		}
		if !Candidate(name, h.Size, fs.FileMode(h.Mode)) {
			continue
		}
		if h.Size > o.MaxFileSize {
			res.ErrorList = append(res.ErrorList, fmt.Sprintf("%s!%s%s: not read: larger than %d bytes", outer, prefix, name, o.MaxFileSize))
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		res.Summary.Objects++
		for _, f := range Inspect(name, data, o) {
			f.Location = outer + "!" + prefix + name
			res.Findings = append(res.Findings, f)
		}
	}
	res.Findings = append(res.Findings, mergeLayers(layers, order)...)
	if image != "" {
		for i := range res.Findings {
			res.Findings[i].Labels["image"] = image
		}
	}
	return nil
}

// mergeLayers returns the findings still visible in the final image. The
// layer order comes from the image manifest; without one, the order is not
// known, so every layer's findings are kept (nothing is hidden on a guess).
func mergeLayers(layers []*layerResult, order []string) []scan.Finding {
	if len(order) > 0 {
		pos := map[string]int{}
		for i, n := range order {
			pos[cleanPath(n)] = i
		}
		known := true
		for _, l := range layers {
			if _, ok := pos[cleanPath(l.name)]; !ok {
				known = false // a layer the manifest does not list: keep it, but do not trust the order
			}
		}
		if known {
			sort.SliceStable(layers, func(i, j int) bool { return pos[cleanPath(layers[i].name)] < pos[cleanPath(layers[j].name)] })
		} else {
			order = nil
		}
	}
	var out []scan.Finding
	for i, l := range layers {
		for _, f := range l.findings {
			p := f.Labels["path"]
			hidden := false
			if len(order) > 0 {
				for _, upper := range layers[i+1:] {
					if upper.hides(p) {
						hidden = true
						break
					}
				}
			}
			delete(f.Labels, "path")
			if !hidden {
				out = append(out, f)
			}
		}
	}
	return out
}

// scanLayer walks one image layer as a stream.
func scanLayer(ctx context.Context, r io.Reader, outer, name string, o Options, res *scan.Result) (*layerResult, error) {
	l := &layerResult{name: name, paths: map[string]bool{}}
	br := bufio.NewReaderSize(r, 1<<16)
	if peek, _ := br.Peek(2); isGzip(peek) {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		br = bufio.NewReaderSize(zr, 1<<16)
	}
	tr := tar.NewReader(br)
	for {
		if ctx.Err() != nil {
			return l, ctx.Err()
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return l, nil
		}
		if err != nil {
			return l, err
		}
		p := cleanPath(h.Name)
		dir, base := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		if strings.HasPrefix(base, ".wh.") {
			if base == ".wh..wh..opq" {
				l.opaque = append(l.opaque, dir)
			} else {
				l.whiteouts = append(l.whiteouts, strings.TrimPrefix(path.Join(dir, strings.TrimPrefix(base, ".wh.")), "/"))
			}
			continue
		}
		if h.Typeflag != tar.TypeDir {
			l.paths[p] = true
		}
		if h.Typeflag != tar.TypeReg || !Candidate(p, h.Size, fs.FileMode(h.Mode)) {
			continue
		}
		if h.Size > o.MaxFileSize {
			res.ErrorList = append(res.ErrorList, fmt.Sprintf("%s!%s: not read: larger than %d bytes", outer, p, o.MaxFileSize))
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return l, err
		}
		res.Summary.Objects++
		for _, f := range Inspect(p, data, o) {
			f.Location = outer + "!" + p
			f.Labels["layer"] = name
			f.Labels["path"] = p
			l.findings = append(l.findings, f)
		}
	}
}

func finish(res *scan.Result) {
	found := res.Findings
	res.Findings = nil
	res.Summary.ByRisk, res.Summary.ByFormat, res.Summary.ByMigrate = map[string]int{}, map[string]int{}, map[string]int{}
	for _, f := range found {
		res.Add(f, algo.RiskNone)
	}
	res.Summary.Errors = len(res.ErrorList)
	res.Finish()
}
