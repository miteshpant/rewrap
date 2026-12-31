package netscan

// Passive discovery: what real traffic negotiates, read from network sensor
// and firewall logs instead of connecting to anything.
//
//   - Zeek ssl.log, ssh.log and (optionally) x509.log, in Zeek's
//     tab-separated format or as JSON lines, plain or gzip-compressed;
//   - firewall TLS / decryption logs exported as CSV with a header row
//     (for example PAN-OS Monitor > Logs > Decryption); columns are matched
//     by name, so other vendors' exports with similar columns work too;
//   - proxy and load balancer access logs, one connection or request per
//     line, as JSON or key=value pairs (nginx with $ssl_curve, for
//     example). Fields are matched by name like CSV columns; a field file
//     (Observer.Fields) names fields a log calls something else.
//
// Records are grouped by server endpoint (the name the client asked for,
// else the server address, and the port). One finding per endpoint says
// how many connections used a post-quantum key exchange, which groups,
// protocol versions and ciphers were negotiated, and by how many clients.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// Formats reported for observed traffic.
const (
	FormatTLSObserved = "TLS traffic (observed)"
	FormatSSHObserved = "SSH traffic (observed)"
)

// maxClients bounds the distinct clients remembered per endpoint.
const maxClients = 10000

// Observer accumulates log records. Not safe for concurrent use.
type Observer struct {
	tls   map[endpointKey]*tlsAgg
	ssh   map[endpointKey]*sshAgg
	certs map[string]certInfo // x509.log, by fingerprint or file id

	Files   int // log files read
	Records int // TLS and SSH records used
	Skipped int // records without enough information
	errs    []string

	// Fields names, per field (server, port, client, sni, version, group,
	// kex, cipher, enc, error, time, resumed), the names a log uses for
	// it, tried before the built-in ones. Set it before reading.
	Fields map[string][]string

	cov *coverage // post-quantum share per service, client group and day

	// conns are the access log connections already counted, by log,
	// client and connection number: one handshake each (review HR-10).
	conns map[string]bool
}

type endpointKey struct{ host, port string }

type counter map[string]int

func (c counter) add(k string) {
	if k != "" {
		c[k]++
	}
}

func (c counter) keys() []string {
	k := make([]string, 0, len(c))
	for x := range c {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// sorted is "a (3), b (1)", most frequent first.
func (c counter) sorted() string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if c[keys[i]] != c[keys[j]] {
			return c[keys[i]] > c[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s (%d)", k, c[k])
	}
	return strings.Join(parts, ", ")
}

type seen struct {
	conns, failed, resumed int
	clients                map[string]bool
	addrs                  map[string]bool
	sources                map[string]bool
	first, last            time.Time
}

func newSeen() seen {
	return seen{clients: map[string]bool{}, addrs: map[string]bool{}, sources: map[string]bool{}}
}

func (s *seen) note(client, addr, source string, ts time.Time) {
	if client != "" && len(s.clients) < maxClients {
		s.clients[client] = true
	}
	if addr != "" && len(s.addrs) < 100 {
		s.addrs[addr] = true
	}
	s.sources[source] = true
	if !ts.IsZero() {
		if s.first.IsZero() || ts.Before(s.first) {
			s.first = ts
		}
		if ts.After(s.last) {
			s.last = ts
		}
	}
}

type tlsAgg struct {
	seen
	groups    counter // key exchange, for connections where it is known
	pq        int     // connections with a post-quantum key exchange
	classical map[string]bool
	versions  counter
	ciphers   counter // symmetric part
	rsaKex    int
	certs     map[string]bool
	kexKnown  int
	// unknownGroups counts connections whose group Rewrap does not
	// recognise: neither post-quantum nor classical, so they are left out
	// of kexKnown rather than counted as classical.
	unknownGroups counter
	errorNotes    counter
}

type sshAgg struct {
	seen
	kex, hostKeys, ciphers, macs, servers counter
	pq                                    int
}

// NewObserver returns an empty observer.
func NewObserver() *Observer {
	return &Observer{tls: map[endpointKey]*tlsAgg{}, ssh: map[endpointKey]*sshAgg{}, certs: map[string]certInfo{}, cov: newCoverage()}
}

// ReadPath reads a log file, or every log in a directory tree: files named
// ssl*, ssh* or x509* (.log, .json, optionally .gz) and *.csv.
func (o *Observer) ReadPath(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return o.readFile(path)
	}
	n := 0
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			o.errs = append(o.errs, err.Error())
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() || !logName(d.Name()) {
			return nil
		}
		n++
		if err := o.readFile(p); err != nil {
			o.errs = append(o.errs, err.Error())
		}
		return nil
	})
	if err == nil && n == 0 {
		err = fmt.Errorf("%s: no ssl, ssh, x509, access or CSV logs in this folder", path)
	}
	return err
}

func logName(name string) bool {
	n := strings.TrimSuffix(strings.ToLower(name), ".gz")
	if strings.HasSuffix(n, ".csv") {
		return true
	}
	if strings.HasSuffix(n, ".jsonl") {
		return true
	}
	if !strings.HasSuffix(n, ".log") && !strings.HasSuffix(n, ".json") {
		return false
	}
	return strings.HasPrefix(n, "ssl") || strings.HasPrefix(n, "ssh") || strings.HasPrefix(n, "x509") || strings.Contains(n, "access")
}

func (o *Observer) readFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := o.Read(path, f); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Read reads one log. name is used for messages and to tell Zeek logs apart
// when their own header does not say.
func (o *Observer) Read(name string, r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	if b, _ := br.Peek(2); len(b) == 2 && b[0] == 0x1f && b[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		br = bufio.NewReaderSize(gz, 64<<10)
	}
	o.Files++
	first, _ := br.Peek(512)
	trimmed := strings.TrimLeft(string(first), " \t\r\n\ufeff")
	switch {
	case strings.HasPrefix(trimmed, "#separator"):
		return o.readZeekTSV(br)
	case strings.HasPrefix(trimmed, "{"):
		return o.readZeekJSON(br, name)
	case trimmed == "":
		return nil
	}
	// key=value lines are told apart by their whole first line: with a user
	// agent, an access log's lines often run past 512 bytes (review HR-4).
	whole, _ := br.Peek(br.Size())
	if kvLine(strings.TrimLeft(string(whole), " \t\r\n\ufeff")) {
		return o.readKV(br, name)
	}
	return o.readCSV(br)
}

// ---------------------------------------------------------------- Zeek

func (o *Observer) readZeekTSV(r *bufio.Reader) error {
	sep := "\t"
	var path string
	var fields []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			key, val, _ := strings.Cut(line[1:], sepOr(sep, line))
			switch key {
			case "separator":
				if s, err := strconv.Unquote(`"` + strings.TrimSpace(strings.TrimPrefix(line, "#separator")) + `"`); err == nil && s != "" {
					sep = s
				}
			case "path":
				path = val
			case "fields":
				fields = strings.Split(val, sep)
			}
			continue
		}
		if fields == nil || line == "" {
			continue
		}
		vals := strings.Split(line, sep)
		rec := make(map[string]string, len(fields))
		for i, f := range fields {
			if i < len(vals) && vals[i] != "-" && vals[i] != "(empty)" {
				rec[f] = vals[i]
			}
		}
		o.zeekRecord(path, rec)
	}
	return sc.Err()
}

// sepOr splits a "#key value" header line: Zeek separates header fields
// with the log separator, except the #separator line itself (a space).
func sepOr(sep, line string) string {
	if strings.HasPrefix(line, "#separator") {
		return " "
	}
	return sep
}

func (o *Observer) readZeekJSON(r *bufio.Reader, name string) error {
	// Zeek writes one JSON object per line. A malformed line is skipped
	// and counted, not the end of the file: the connections after it
	// still count (QA SCAN-17).
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	base := strings.ToLower(filepath.Base(name))
	bad, line, n := 0, 0, 0
	var firstErr error
	for {
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return fmt.Errorf("JSON log: %w", err)
			}
			if bad > 0 {
				return fmt.Errorf("JSON log: %d malformed line(s) skipped, the first at line %d: %v", bad, line, firstErr)
			}
			return nil
		}
		n++
		text := bytes.TrimSpace(sc.Bytes())
		if len(text) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(text, &m); err != nil {
			if bad == 0 {
				firstErr, line = err, n
			}
			bad++
			continue
		}
		rec := map[string]string{}
		flatten("", m, rec)
		path := rec["_path"]
		if path == "" && rec["id.resp_h"] == "" && rec["id.orig_h"] == "" && o.accessRecord(rec) {
			o.addMapped(func(field string) string { return o.lookup(rec, field) }, "access log", false)
			continue
		}
		if path == "" {
			switch {
			case strings.HasPrefix(base, "ssl"), rec["cipher"] != "" || rec["curve"] != "" || rec["server_name"] != "":
				path = "ssl"
			case strings.HasPrefix(base, "ssh"), rec["kex_alg"] != "" || rec["host_key_alg"] != "":
				path = "ssh"
			case strings.HasPrefix(base, "x509"), rec["certificate.key_alg"] != "":
				path = "x509"
			}
		}
		o.zeekRecord(path, rec)
	}
}

func flatten(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if prefix != "" {
				k = prefix + "." + k
			}
			flatten(k, x, out)
		}
	case []any:
		parts := make([]string, 0, len(t))
		for _, x := range t {
			parts = append(parts, fmt.Sprint(x))
		}
		out[prefix] = strings.Join(parts, ",")
	case nil:
	case float64:
		out[prefix] = strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		out[prefix] = map[bool]string{true: "T", false: "F"}[t]
	default:
		out[prefix] = fmt.Sprint(t)
	}
}

func (o *Observer) zeekRecord(path string, rec map[string]string) {
	switch {
	case strings.HasPrefix(path, "ssl"):
		fp := firstOf(rec["cert_chain_fps"], rec["cert_chain_fuids"])
		o.addTLS(tlsRecord{
			server: rec["id.resp_h"], port: rec["id.resp_p"], client: rec["id.orig_h"], sni: rec["server_name"],
			version: rec["version"], cipher: rec["cipher"], group: rec["curve"],
			established: rec["established"] != "F", resumed: rec["resumed"] == "T",
			ts: zeekTime(rec["ts"]), cert: fp, source: "Zeek ssl.log",
		})
	case strings.HasPrefix(path, "ssh"):
		o.addSSH(rec)
	case strings.HasPrefix(path, "x509"):
		o.addCert(rec)
	default:
		o.Skipped++
	}
}

func firstOf(list ...string) string {
	for _, l := range list {
		if f, _, _ := strings.Cut(l, ","); f != "" {
			return f
		}
	}
	return ""
}

func zeekTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		// Only times between 1990 and 2200 are real log times: NaN, Inf
		// and huge numbers gave impossible dates (review HR-7).
		if !(f >= minLogTime && f <= maxLogTime) {
			return time.Time{}
		}
		sec := int64(f)
		return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC()
	}
	return sane(parseTime(s))
}

// Bounds for a log time, in Unix seconds: 1990 to 2200.
const (
	minLogTime = 631152000
	maxLogTime = 7258118400
)

// sane returns t, or the zero time when t is outside the bounds of a real
// log time.
func sane(t time.Time) time.Time {
	if t.IsZero() || t.Unix() < minLogTime || t.Unix() > maxLogTime {
		return time.Time{}
	}
	return t
}

func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006/01/02 15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04:05", "02/Jan/2006:15:04:05 -0700"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// ---------------------------------------------------------------- certificates

type certInfo struct {
	key, subject string
	notAfter     time.Time
}

func (o *Observer) addCert(rec map[string]string) {
	id := firstOf(rec["fingerprint"], rec["id"])
	if id == "" {
		o.Skipped++
		return
	}
	var key string
	bits := rec["certificate.key_length"]
	switch strings.ToLower(rec["certificate.key_type"]) {
	case "rsa":
		key = "RSA-" + bits + " signature"
	case "ecdsa", "ec":
		key = "ECDSA-" + strings.TrimPrefix(groupFromName(rec["certificate.curve"]), "ECDH-")
	case "dsa":
		key = "DSA"
	default:
		key = rec["certificate.key_alg"]
	}
	o.certs[id] = certInfo{key: key, subject: rec["certificate.subject"], notAfter: zeekTime(rec["certificate.not_valid_after"])}
}

// ---------------------------------------------------------------- firewall CSV

// csvColumns maps a field to the header names it may have (lower case,
// letters and digits only). PAN-OS names first, then common SIEM names.
var csvColumns = map[string][]string{
	// Proxy access log names follow the firewall ones: nginx's variables
	// ($ssl_curve, $ssl_protocol, $ssl_server_name, $server_port,
	// $remote_addr, $time_iso8601, $ssl_session_reused) and common
	// spellings in other proxies' JSON logs.
	"server": {"destinationaddress", "destinationip", "dst", "dstip", "dstaddr", "destination", "serverip", "serveraddress", "idresph", "serveraddr", "localaddr"},
	"port":   {"destinationport", "dport", "dstport", "serverport", "port", "idrespp", "localport"},
	"client": {"sourceaddress", "sourceip", "src", "srcip", "srcaddr", "source", "clientip", "clientaddress", "idorigh", "remoteaddr", "clientaddr", "downstreamremoteaddress"},
	// The TLS server name before a plain "server_name": nginx logs both,
	// and its server_name is the configured one, often "_" (review HR-5).
	"sni":     {"servernameindication", "sni", "sslservername", "requestedservername", "tlsservername", "tlssni", "servername"},
	"version": {"tlsversion", "sslversion", "protocolversion", "version", "sslprotocol", "tlsprotocol"},
	"kex":     {"tlskeyexchange", "keyexchangealgorithm", "keyexchange", "tlskeyxchg", "kex"},
	"group":   {"ellipticcurve", "negotiatedeccurve", "eccurve", "tlseccurve", "curve", "namedgroup", "keyexchangegroup", "group", "sslcurve", "sslgroup", "tlsgroup", "tlscurve", "sslcurves"},
	"cipher":  {"ciphersuite", "tlsciphersuite", "cipher", "sslcipher", "tlscipher"},
	"enc":     {"tlsencryptionalgorithm", "encryptionalgorithm", "tlsenc", "encryption"},
	"error":   {"error", "errorcode", "errormessage", "tlserror"},
	"time":    {"receivetime", "generatedtime", "timegenerated", "time", "timestamp", "ts", "timeiso8601", "msec", "starttime", "attimestamp"},
	"resumed": {"sslsessionreused", "tlssessionreused", "resumed", "sessionreused"},
	// An access log line is a request; these say which connection it came
	// on, so a connection's handshake is counted once.
	"connrequests": {"connectionrequests", "connrequests", "requestsonconnection", "requestcount"},
	"connid":       {"connection", "connectionid", "connid", "downstreamconnectionid"},
}

// LogFields lists the fields a field file may name.
func LogFields() []string {
	out := make([]string, 0, len(csvColumns))
	for k := range csvColumns {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// LogField reports whether name is a field a field file may name.
func LogField(name string) bool {
	_, ok := csvColumns[name]
	return ok
}

// names lists the names a log may use for a field: those in the field file
// first, then the built-in ones.
func (o *Observer) names(field string) []string {
	var out []string
	for _, n := range o.Fields[field] {
		out = append(out, headerKey(n))
	}
	return append(out, csvColumns[field]...)
}

// lookup reads a field from a record keyed by the log's own names.
func (o *Observer) lookup(rec map[string]string, field string) string {
	if len(rec) == 0 {
		return ""
	}
	keyed := make(map[string]string, len(rec))
	for k, v := range rec {
		hk := headerKey(k)
		if strings.HasPrefix(k, "@") {
			// Logstash's own fields (@version, @timestamp) keep their
			// mark, so @version is not read as the TLS version (HR-5).
			hk = "at" + hk
		}
		if _, dup := keyed[hk]; !dup {
			keyed[hk] = v
		}
	}
	for _, n := range o.names(field) {
		if v, ok := keyed[n]; ok {
			v = strings.TrimSpace(v)
			if v == "" || v == "-" || strings.EqualFold(v, "none") || strings.EqualFold(v, "n/a") {
				return ""
			}
			return v
		}
	}
	return ""
}

// accessRecord reports whether a JSON or key=value record is a proxy access
// log line: it names a TLS key exchange group or version under a field
// Rewrap reads, and a server or server name.
func (o *Observer) accessRecord(rec map[string]string) bool {
	if o.lookup(rec, "group") == "" && o.lookup(rec, "version") == "" && o.lookup(rec, "cipher") == "" {
		return false
	}
	return o.lookup(rec, "sni") != "" || o.lookup(rec, "server") != ""
}

// addMapped adds one connection read through the field names. Access logs
// write a line for a request on an established connection, so a line is a
// successful handshake unless it carries an error field.
func (o *Observer) addMapped(get func(string) string, source string, defaultPort bool) {
	errText := get("error")
	if strings.EqualFold(errText, "0") || strings.EqualFold(errText, "false") {
		errText = ""
	}
	rec := tlsRecord{
		server: get("server"), port: get("port"), client: get("client"), sni: get("sni"),
		version: get("version"), cipher: get("cipher"), group: get("group"), kex: get("kex"),
		enc: get("enc"), established: errText == "", ts: zeekTime(get("time")), source: source,
		errText: errText, resumed: reused(get("resumed")),
	}
	if rec.port == "" {
		rec.port = "443"
	}
	// A request after the first on its connection made no handshake of its
	// own (review HR-10).
	if n, err := strconv.Atoi(strings.TrimSpace(get("connrequests"))); err == nil && n > 1 {
		return
	}
	perRequest := false
	if id := strings.TrimSpace(get("connid")); id != "" {
		key := rec.source + "\x00" + rec.client + "\x00" + id
		if o.conns[key] {
			return
		}
		if o.conns == nil || len(o.conns) >= 1_000_000 {
			o.conns = map[string]bool{} // bounded: a very long log may count a connection twice
		}
		o.conns[key] = true
	} else if get("connrequests") == "" {
		perRequest = true
	}
	before := o.cov.total.Connections
	o.addTLS(rec)
	if perRequest && o.cov.total.Connections > before {
		o.cov.perRequest++
	}
}

// reused reads a session-resumption flag: nginx writes "r" (reused) or ".",
// others true/false, yes/no, T/F or 1/0.
func reused(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "r", "true", "yes", "t", "1":
		return true
	}
	return false
}

// ---------------------------------------------------------------- key=value

// kvLine reports whether a log's first line is key=value pairs
// (key=value key2="value with spaces"), as proxies write with a
// key=value log format.
func kvLine(first string) bool {
	line, _, _ := strings.Cut(first, "\n")
	return len(parseKV(strings.TrimSpace(line))) >= 2
}

// parseKV splits key=value pairs; values may be double-quoted.
func parseKV(line string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(line); {
		for i < len(line) && line[i] == ' ' {
			i++
		}
		eq := strings.IndexByte(line[i:], '=')
		if eq <= 0 {
			break
		}
		key := line[i : i+eq]
		if strings.ContainsAny(key, " \t\"") {
			return nil
		}
		i += eq + 1
		var val string
		if i < len(line) && line[i] == '"' {
			end := strings.IndexByte(line[i+1:], '"')
			if end < 0 {
				return nil
			}
			val, i = line[i+1:i+1+end], i+end+2
		} else {
			end := strings.IndexByte(line[i:], ' ')
			if end < 0 {
				end = len(line) - i
			}
			val, i = line[i:i+end], i+end
		}
		out[key] = val
	}
	return out
}

func (o *Observer) readKV(r io.Reader, name string) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	bad := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rec := parseKV(line)
		if rec == nil || !o.accessRecord(rec) {
			bad++
			o.Skipped++
			continue
		}
		o.addMapped(func(field string) string { return o.lookup(rec, field) }, "access log", true)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if bad > 0 && o.Records == 0 {
		return fmt.Errorf("key=value log: none of %d line(s) names a server and a TLS version, cipher or key exchange group (name the fields with --fields)", bad)
	}
	return nil
}

func headerKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (o *Observer) readCSV(r io.Reader) error {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	header, err := cr.Read()
	if err != nil {
		return fmt.Errorf("CSV header: %w", err)
	}
	idx := map[string]int{}
	pos := map[string]int{}
	for i, h := range header {
		if _, dup := pos[headerKey(h)]; !dup {
			pos[headerKey(h)] = i
		}
	}
	for field := range csvColumns {
		for _, n := range o.names(field) {
			if i, ok := pos[n]; ok {
				idx[field] = i
				break
			}
		}
	}
	_, hasServer := idx["server"]
	_, hasSNI := idx["sni"]
	_, hasVersion := idx["version"]
	_, hasGroup := idx["group"]
	_, hasKex := idx["kex"]
	if !hasServer && !hasSNI || !hasVersion && !hasGroup && !hasKex {
		return errors.New("not a recognized log: a CSV needs a header row with a destination address or server name column, and a TLS version, key exchange or elliptic curve column (Zeek logs are read in their own format)")
	}
	get := func(row []string, field string) string {
		if i, ok := idx[field]; ok && i < len(row) {
			v := strings.TrimSpace(row[i])
			if v == "-" || strings.EqualFold(v, "none") || strings.EqualFold(v, "n/a") {
				return ""
			}
			return v
		}
		return ""
	}
	for {
		row, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		errText := get(row, "error")
		rec := tlsRecord{
			server: get(row, "server"), port: get(row, "port"), client: get(row, "client"), sni: get(row, "sni"),
			version: get(row, "version"), cipher: get(row, "cipher"), group: get(row, "group"), kex: get(row, "kex"),
			enc: get(row, "enc"), established: errText == "", ts: zeekTime(get(row, "time")), source: "firewall log",
			errText: errText, resumed: reused(get(row, "resumed")),
		}
		if rec.port == "" {
			rec.port = "443"
		}
		o.addTLS(rec)
	}
}

// ---------------------------------------------------------------- TLS records

type tlsRecord struct {
	server, port, client, sni string
	version, cipher, group    string
	kex, enc                  string // firewall logs: key exchange and encryption separately
	established, resumed      bool
	ts                        time.Time
	cert, source, errText     string
}

func (o *Observer) addTLS(r tlsRecord) {
	host := strings.ToLower(strings.TrimSuffix(r.sni, "."))
	if !ValidHost(host) {
		// The server name is whatever the client sent: only a real host
		// name becomes part of a location (and of a suggested command);
		// anything else falls back to the server address (review HR-3).
		host = r.server
	}
	if host != "" && !ValidHost(host) && net.ParseIP(host) == nil {
		o.Skipped++
		return
	}
	if host == "" || r.port == "" || r.established && r.version == "" && r.cipher == "" && r.group == "" && r.kex == "" {
		o.Skipped++
		return
	}
	k := endpointKey{host, r.port}
	outcome := outUnknown
	defer func() { o.cov.note("tls://"+net.JoinHostPort(k.host, k.port), r.client, r.ts, outcome, r.errText) }()
	a := o.tls[k]
	if a == nil {
		a = &tlsAgg{seen: newSeen(), groups: counter{}, classical: map[string]bool{}, versions: counter{}, ciphers: counter{}, certs: map[string]bool{}, errorNotes: counter{}, unknownGroups: counter{}}
		o.tls[k] = a
	}
	o.Records++
	a.note(r.client, r.server, r.source, r.ts)
	if !r.established {
		outcome = outFailed
		a.failed++
		if r.errText != "" {
			a.errorNotes.add(r.errText)
		}
		return
	}
	a.conns++
	a.versions.add(tlsVersion(r.version))
	if r.cipher != "" {
		a.ciphers.add(symmetricOf(r.cipher))
	} else if r.enc != "" {
		a.ciphers.add(strings.ToUpper(strings.ReplaceAll(r.enc, "_", "-")))
	}
	if r.cert != "" && len(a.certs) < 20 {
		a.certs[r.cert] = true
	}
	if r.resumed {
		outcome = outResumed
		a.resumed++ // a resumed session reuses an earlier key exchange
		return
	}
	group := groupFromName(r.group)
	switch {
	case group != "":
	case strings.HasPrefix(r.cipher, "TLS_RSA_") || strings.EqualFold(r.kex, "RSA"):
		group = "RSA key transport"
		a.rsaKex++
	case strings.HasPrefix(r.cipher, "TLS_DHE_") || strings.EqualFold(r.kex, "DHE") || strings.EqualFold(r.kex, "DH"):
		group = "Diffie-Hellman"
	}
	if group == "" {
		return
	}
	if !knownGroup(group) {
		a.unknownGroups.add(printable(group, 64))
		return
	}
	a.kexKnown++
	a.groups.add(group)
	if postQuantum(group) {
		outcome = outPQ
		a.pq++
		return
	}
	outcome = outClassical
	if r.client != "" && len(a.classical) < 20 {
		a.classical[r.client] = true
	}
}

// tlsVersion turns TLSv13, TLS1.3, TLSv1.2 or SSLv3 into "TLS 1.3" etc.
func tlsVersion(v string) string {
	n := strings.ToUpper(strings.NewReplacer("v", "", "V", "", ".", "", " ", "", "_", "").Replace(v))
	switch n {
	case "TLS13", "TLS1_3":
		return "TLS 1.3"
	case "TLS12":
		return "TLS 1.2"
	case "TLS11":
		return "TLS 1.1"
	case "TLS10", "TLS1":
		return "TLS 1.0"
	case "SSL3", "SSL30":
		return "SSL 3.0"
	case "SSL2", "SSL20":
		return "SSL 2.0"
	}
	return v
}

// pqGroupNames maps key exchange group names, as Zeek, firewalls and
// libraries write them (normalized to upper-case letters and digits), to
// the names Rewrap classifies. Zeek writes unknown-N for groups it does not
// know; N is the IANA code point.
var pqGroupNames = map[string]string{
	"X25519MLKEM768": "X25519MLKEM768", "UNKNOWN4588": "X25519MLKEM768", "4588": "X25519MLKEM768", "0X11EC": "X25519MLKEM768",
	"SECP256R1MLKEM768": "SecP256r1MLKEM768", "P256MLKEM768": "SecP256r1MLKEM768", "UNKNOWN4587": "SecP256r1MLKEM768", "4587": "SecP256r1MLKEM768",
	"SECP384R1MLKEM1024": "SecP384r1MLKEM1024", "P384MLKEM1024": "SecP384r1MLKEM1024", "UNKNOWN4589": "SecP384r1MLKEM1024", "4589": "SecP384r1MLKEM1024",
	"X25519KYBER768DRAFT00": "X25519Kyber768Draft00", "X25519KYBER768": "X25519Kyber768Draft00", "UNKNOWN25497": "X25519Kyber768Draft00", "25497": "X25519Kyber768Draft00",
	"MLKEM512": "ML-KEM-512", "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024",
	"UNKNOWN512": "ML-KEM-512", "UNKNOWN513": "ML-KEM-768", "UNKNOWN514": "ML-KEM-1024",
}

var classicalGroupNames = map[string]string{
	"X25519": "X25519", "CURVE25519": "X25519", "X448": "X448",
	"SECP256R1": "ECDH-P256", "PRIME256V1": "ECDH-P256", "P256": "ECDH-P256", "NISTP256": "ECDH-P256",
	"SECP384R1": "ECDH-P384", "P384": "ECDH-P384", "NISTP384": "ECDH-P384",
	"SECP521R1": "ECDH-P521", "P521": "ECDH-P521", "NISTP521": "ECDH-P521",
}

// groupCodes maps IANA TLS supported-group code points to the names
// Rewrap classifies, for logs that write the number (0x11EC, 4588,
// unknown-4588) instead of a name.
var groupCodes = map[uint64]string{
	23: "ECDH-P256", 24: "ECDH-P384", 25: "ECDH-P521", 29: "X25519", 30: "X448",
	31: "ECDH-brainpoolP256r1", 32: "ECDH-brainpoolP384r1", 33: "ECDH-brainpoolP512r1",
	256: "Diffie-Hellman", 257: "Diffie-Hellman", 258: "Diffie-Hellman", 259: "Diffie-Hellman", 260: "Diffie-Hellman",
	512: "ML-KEM-512", 513: "ML-KEM-768", 514: "ML-KEM-1024",
	4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024",
	25497: "X25519Kyber768Draft00", 25498: "SecP256r1Kyber768Draft00",
}

// groupCode reads a code point written as 0x11ec, 4588 or unknown-4588.
func groupCode(s string) (string, bool) {
	l := strings.ToLower(strings.TrimSpace(s))
	l = strings.TrimPrefix(strings.TrimPrefix(l, "unknown-"), "unknown_")
	base := 10
	if strings.HasPrefix(l, "0x") {
		l, base = l[2:], 16
	}
	if l == "" || len(l) > 6 {
		return "", false
	}
	v, err := strconv.ParseUint(l, base, 32)
	if err != nil {
		return "", false
	}
	g, ok := groupCodes[v]
	return g, ok
}

// knownGroup reports whether a normalized group is one Rewrap can rate:
// a post-quantum or classical key exchange.
func knownGroup(g string) bool {
	switch g {
	case "RSA key transport", "Diffie-Hellman":
		return true
	}
	return algo.Classify(g).Kind == algo.Asymmetric
}

// groupFromName normalizes a key exchange group name, or returns "".
// "X25519MLKEM768 (0x11EC)" is read by its name, or failing that its code.
func groupFromName(s string) string {
	if i := strings.Index(s, "("); i > 0 && strings.HasSuffix(strings.TrimSpace(s), ")") {
		outer := groupFromName(s[:i])
		if knownGroup(outer) {
			return outer
		}
		if inner := groupFromName(strings.TrimSuffix(strings.TrimSpace(s[i+1:]), ")")); knownGroup(inner) {
			return inner
		}
	}
	if g, ok := groupCode(s); ok {
		return g
	}
	n := strings.ToUpper(headerKey(s))
	if n == "" {
		return ""
	}
	if g, ok := pqGroupNames[n]; ok {
		return g
	}
	if g, ok := classicalGroupNames[n]; ok {
		return g
	}
	if strings.HasPrefix(n, "FFDHE") {
		return "Diffie-Hellman"
	}
	if strings.HasPrefix(n, "BRAINPOOL") {
		return "ECDH-" + strings.TrimSpace(s)
	}
	return strings.TrimSpace(s)
}

func postQuantum(group string) bool {
	i := algo.Classify(group)
	return i.Kind == algo.Asymmetric && !i.QuantumVulnerable
}

// ---------------------------------------------------------------- SSH records

func (o *Observer) addSSH(rec map[string]string) {
	host, port := rec["id.resp_h"], rec["id.resp_p"]
	if host == "" || port == "" || rec["kex_alg"] == "" && rec["host_key_alg"] == "" {
		o.Skipped++
		return
	}
	k := endpointKey{host, port}
	a := o.ssh[k]
	if a == nil {
		a = &sshAgg{seen: newSeen(), kex: counter{}, hostKeys: counter{}, ciphers: counter{}, macs: counter{}, servers: counter{}}
		o.ssh[k] = a
	}
	o.Records++
	a.note(rec["id.orig_h"], host, "Zeek ssh.log", zeekTime(rec["ts"]))
	a.conns++
	a.kex.add(rec["kex_alg"])
	a.hostKeys.add(rec["host_key_alg"])
	a.ciphers.add(rec["cipher_alg"])
	a.macs.add(rec["mac_alg"])
	a.servers.add(rec["server"])
	outcome := outUnknown
	if i, ok := sshKex[rec["kex_alg"]]; ok {
		outcome = outClassical
		if !i.QuantumVulnerable {
			outcome = outPQ
			a.pq++
		}
	}
	o.cov.note("ssh://"+net.JoinHostPort(host, port), rec["id.orig_h"], zeekTime(rec["ts"]), outcome, "")
}

// ---------------------------------------------------------------- results

// Result turns what was read into a scan result: one finding per endpoint.
func (o *Observer) Result(source string, opt scan.Options) *scan.Result {
	res := scan.NewResult(source, opt)
	res.Summary.Objects = o.Files
	for _, e := range o.errs {
		res.AddError(e)
		res.Summary.Objects++
	}
	keys := make([]endpointKey, 0, len(o.tls))
	for k := range o.tls {
		keys = append(keys, k)
	}
	sortKeys(keys)
	var cov *scan.TrafficCoverage
	if o.cov.total.Connections+o.cov.total.Failed > 0 {
		cov = o.cov.result()
	}
	suspects := map[string][]string{}
	if cov != nil {
		for _, p := range cov.SuspectPaths {
			suspects[p.Service] = append(suspects[p.Service], fmt.Sprintf("%s (%d failed, %s)", p.Client, p.Failed, map[string]string{"high": "classical works", "medium": "nothing works"}[p.Confidence]))
		}
	}
	for _, k := range keys {
		if f := o.tlsFinding(k, o.tls[k], opt); f != nil {
			if sp := suspects[f.Location]; len(sp) > 0 {
				// Other networks reach this service post-quantum; these
				// fail: a firewall, proxy or ISP may drop the larger
				// handshake. Rewrap pqcheck, run from there, confirms it.
				f.Labels["suspect_paths"] = strings.Join(sp, "; ")
				f.Advice = strings.TrimSpace(f.Advice + " Handshakes from " + strings.Join(sp, ", ") + " fail while other networks reach this service with a post-quantum key exchange: run `rewrap pqcheck " + f.Location + "` from a machine there to test whether the path drops the larger handshake.")
			}
			res.Add(*f, algo.RiskNone)
		}
	}
	keys = keys[:0]
	for k := range o.ssh {
		keys = append(keys, k)
	}
	sortKeys(keys)
	for _, k := range keys {
		res.Add(*o.sshFinding(k, o.ssh[k], opt), algo.RiskNone)
	}
	res.Finish()
	res.TrafficCoverage = cov
	return res
}

// Coverage is the post-quantum share of the connections read so far.
func (o *Observer) Coverage() *scan.TrafficCoverage { return o.cov.result() }

func sortKeys(k []endpointKey) {
	sort.Slice(k, func(i, j int) bool {
		if k[i].host != k[j].host {
			return k[i].host < k[j].host
		}
		return k[i].port < k[j].port
	})
}

func (s *seen) labels(f *scan.Finding) {
	f.Labels["observed_connections"] = strconv.Itoa(s.conns)
	f.Labels["observed_clients"] = strconv.Itoa(len(s.clients))
	if len(s.clients) >= maxClients {
		f.Labels["observed_clients"] = strconv.Itoa(maxClients) + "+"
	}
	f.Labels["addresses"] = joinSet(s.addrs, 5)
	f.Labels["observed_by"] = joinSet(s.sources, 0)
	if !s.first.IsZero() {
		f.Labels["first_seen"] = s.first.Format(time.RFC3339)
		f.Labels["last_seen"] = s.last.Format(time.RFC3339)
	}
}

func joinSet(m map[string]bool, max int) string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	if max > 0 && len(l) > max {
		return strings.Join(l[:max], ", ") + fmt.Sprintf(" and %d more", len(l)-max)
	}
	return strings.Join(l, ", ")
}

func (o *Observer) tlsFinding(k endpointKey, a *tlsAgg, opt scan.Options) *scan.Finding {
	if a.conns == 0 && a.failed == 0 {
		return nil
	}
	f := &scan.Finding{Location: "tls://" + net.JoinHostPort(k.host, k.port), Format: FormatTLSObserved, Migrate: scan.MigrateManual, Labels: map[string]string{}}
	a.labels(f)
	add := func(i algo.Info) { f.Algorithms = append(f.Algorithms, i) }
	var notes []string

	if a.failed > 0 {
		f.Labels["failed_handshakes"] = strconv.Itoa(a.failed)
		if len(a.errorNotes) > 0 {
			notes = append(notes, "failed handshakes: "+a.errorNotes.sorted())
		}
	}
	f.Labels["versions"] = a.versions.sorted()
	f.Labels["ciphers"] = a.ciphers.sorted()
	f.Labels["key_exchange"] = a.groups.sorted()
	for _, v := range a.versions.keys() {
		add(algo.Classify(v))
	}
	for _, c := range a.ciphers.keys() {
		add(algo.Classify(c))
	}

	switch {
	case a.kexKnown == 0:
		f.Labels["pq_key_exchange"] = "unknown"
		if a.conns > 0 && len(a.unknownGroups) == 0 {
			notes = append(notes, "key exchange not in the log (resumed sessions, or the log has no curve column)")
		}
		// Missing evidence is never a clean result (QA SCAN-17).
		f.SetMinRisk(algo.RiskLow)
		if f.Advice == "" {
			f.Advice = "The log does not show this endpoint's key exchange: probe it with `rewrap scan " + f.Location + "`."
		}
	case a.pq == a.kexKnown:
		f.Labels["pq_key_exchange"] = "yes"
	case a.pq > 0:
		f.Labels["pq_key_exchange"] = "partial"
	default:
		f.Labels["pq_key_exchange"] = "no"
	}
	if a.kexKnown > 0 {
		f.Labels["pq_connections"] = fmt.Sprintf("%d of %d", a.pq, a.kexKnown)
	}
	if len(a.classical) > 0 {
		f.Labels["classical_clients"] = joinSet(a.classical, 5)
	}
	if len(a.unknownGroups) > 0 {
		f.Labels["unknown_groups"] = a.unknownGroups.sorted()
		notes = append(notes, "key exchange group not recognised: "+a.unknownGroups.sorted())
		for _, g := range a.unknownGroups.keys() {
			add(algo.Info{Name: "TLS group " + g, Kind: algo.Unknown, Risk: algo.RiskMedium,
				Advice: fmt.Sprintf("%d connections used the key exchange group %q, which Rewrap does not recognise, so they are not counted as post-quantum or classical: probe the endpoint with `rewrap scan %s`.", a.unknownGroups[g], g, f.Location)})
		}
	}
	for _, g := range a.groups.keys() {
		n := a.groups[g]
		if g == "RSA key transport" {
			i := algo.Classify("RSA")
			i.Advice = fmt.Sprintf("RSA key transport in %d of %d connections: no forward secrecy, and quantum-vulnerable. Disable TLS_RSA_* cipher suites on the server.", n, a.kexKnown)
			add(i)
			continue
		}
		i := algo.Classify(g)
		if postQuantum(g) {
			add(i)
			continue
		}
		if a.pq > 0 {
			i.Advice = fmt.Sprintf("%d of %d connections used %s: the server supports a post-quantum key exchange, but these clients did not offer one (see classical_clients). Update those clients, or check that a proxy or firewall on the path is not removing it.", n, a.kexKnown, g)
		} else {
			i.Advice = fmt.Sprintf("Every observed connection (%d) used a quantum-vulnerable key exchange: recorded traffic can be decrypted later. Enable the hybrid group X25519MLKEM768 on the server (`rewrap remediate` shows how) and check clients offer it.", a.kexKnown)
		}
		add(i)
	}

	var subjects []string
	fps := make([]string, 0, len(a.certs))
	for fp := range a.certs {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	for _, fp := range fps {
		if c, ok := o.certs[fp]; ok {
			if c.key != "" {
				add(algo.Classify(c.key))
			}
			if c.subject != "" {
				subjects = append(subjects, c.subject)
			}
			if !c.notAfter.IsZero() {
				f.Labels["not_after"] = c.notAfter.Format(time.RFC3339)
			}
		}
	}
	if len(subjects) > 0 {
		sort.Strings(subjects)
		f.Labels["subject"] = subjects[0]
	}

	switch f.Labels["pq_key_exchange"] {
	case "yes":
		notes = append([]string{fmt.Sprintf("post-quantum key exchange on all %d connections", a.kexKnown)}, notes...)
	case "partial", "no":
		notes = append([]string{"post-quantum key exchange on " + f.Labels["pq_connections"] + " connections"}, notes...)
	}
	f.Detail = fmt.Sprintf("observed %d connections from %s clients", a.conns, f.Labels["observed_clients"])
	if f.Labels["versions"] != "" {
		f.Detail += "; " + f.Labels["versions"]
	}
	if len(notes) > 0 {
		f.Detail += "; " + strings.Join(notes, "; ")
	}
	return f.Finalize(opt)
}

func (o *Observer) sshFinding(k endpointKey, a *sshAgg, opt scan.Options) *scan.Finding {
	f := &scan.Finding{Location: "ssh://" + net.JoinHostPort(k.host, k.port), Format: FormatSSHObserved, Migrate: scan.MigrateManual, Labels: map[string]string{}}
	a.labels(f)
	f.Labels["kex"] = a.kex.sorted()
	f.Labels["host_keys"] = a.hostKeys.sorted()
	f.Labels["ciphers"] = a.ciphers.sorted()
	if len(a.servers) > 0 {
		f.Labels["banner"] = a.servers.sorted()
	}
	kexed := 0
	for _, n := range a.kex {
		kexed += n
	}
	f.Labels["pq_connections"] = fmt.Sprintf("%d of %d", a.pq, kexed)
	switch {
	case kexed == 0:
		f.Labels["pq_key_exchange"] = "unknown"
		f.SetMinRisk(algo.RiskLow) // missing evidence is never a clean result (QA SCAN-17)
	case a.pq == kexed:
		f.Labels["pq_key_exchange"] = "yes"
	case a.pq > 0:
		f.Labels["pq_key_exchange"] = "partial"
	default:
		f.Labels["pq_key_exchange"] = "no"
	}
	for _, kx := range a.kex.keys() {
		n := a.kex[kx]
		i, ok := sshKex[kx]
		if !ok {
			i = algo.Info{Name: "SSH key exchange " + kx, Kind: algo.Asymmetric, QuantumVulnerable: true, Risk: algo.RiskHigh}
		}
		if i.QuantumVulnerable {
			i.Advice = fmt.Sprintf("%d of %d sessions used %s: recorded sessions can be decrypted later. Enable mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 (OpenSSH 9.0+) on the server and its clients.", n, kexed, kx)
		}
		f.Algorithms = append(f.Algorithms, i)
	}
	for _, hk := range a.hostKeys.keys() {
		if i, ok := sshHostKeyInfo(hk); ok {
			f.Algorithms = append(f.Algorithms, i)
		}
	}
	var weak []string
	for _, c := range []counter{a.kex, a.hostKeys, a.ciphers, a.macs} {
		for _, x := range c.keys() {
			if i, ok := weakSSH[x]; ok {
				f.Algorithms = append(f.Algorithms, i)
				weak = append(weak, x)
			}
		}
	}
	sort.Strings(weak)
	f.Detail = fmt.Sprintf("observed %d sessions from %s clients; post-quantum key exchange on %s", a.conns, f.Labels["observed_clients"], f.Labels["pq_connections"])
	if len(weak) > 0 {
		f.Detail += "; weak algorithms used: " + strings.Join(weak, ", ")
	}
	return f.Finalize(opt)
}

// ImportLogs reads log files or folders and returns one result.
func ImportLogs(paths []string, opt scan.Options) (*scan.Result, error) {
	return ImportLogsWith(paths, opt, nil)
}

// ImportLogsWith is ImportLogs with a field file: per field, the names the
// logs use for it (see Observer.Fields).
func ImportLogsWith(paths []string, opt scan.Options, fields map[string][]string) (*scan.Result, error) {
	o := NewObserver()
	o.Fields = fields
	for _, p := range paths {
		if err := o.ReadPath(p); err != nil {
			o.errs = append(o.errs, err.Error())
		}
	}
	source := strings.Join(paths, ", ")
	if len(paths) > 3 {
		source = fmt.Sprintf("%d log locations", len(paths))
	}
	if o.Records == 0 {
		if len(o.errs) > 0 {
			return nil, errors.New(strings.Join(o.errs, "; "))
		}
		return nil, errors.New("no TLS or SSH connections found in the logs (for a firewall log, check that successful handshakes are logged, not only failures)")
	}
	return o.Result("traffic logs: "+source, opt), nil
}

// Endpoint is a server the logs show connections to.
type Endpoint struct {
	Proto       string // "tls" or "ssh"
	Host, Port  string // the name clients asked for, else the server address
	Connections int    // established connections
	Clients     int    // distinct clients (counted up to 10,000)
	PQ          int    // connections that used a post-quantum key exchange
}

// Endpoints lists every server seen, sorted by protocol, host and port. It
// is how logs reveal endpoints nobody listed.
func (o *Observer) Endpoints() []Endpoint {
	var out []Endpoint
	for _, proto := range []string{"tls", "ssh"} {
		var keys []endpointKey
		if proto == "tls" {
			for k := range o.tls {
				keys = append(keys, k)
			}
		} else {
			for k := range o.ssh {
				keys = append(keys, k)
			}
		}
		sortKeys(keys)
		for _, k := range keys {
			e := Endpoint{Proto: proto, Host: k.host, Port: k.port}
			if proto == "tls" {
				a := o.tls[k]
				e.Connections, e.Clients, e.PQ = a.conns, len(a.clients), a.pq
			} else {
				a := o.ssh[k]
				e.Connections, e.Clients, e.PQ = a.conns, len(a.clients), a.pq
			}
			out = append(out, e)
		}
	}
	return out
}

// Errors lists the files that could not be read.
func (o *Observer) Errors() []string { return o.errs }

// ValidHost reports whether s is an IP address (without a zone) or a DNS
// host name: dot-separated labels of 1 to 63 letters, digits, hyphens and
// underscores, not starting or ending with a hyphen, at most 253
// characters, with at least one letter (so "_", "a..b", "foo-" and
// "12345" are not names) (review HR-23). Safe in a location and a command.
func ValidHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if ip := net.ParseIP(s); ip != nil {
		return !strings.Contains(s, "%")
	}
	letter := false
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, "_") == "" {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
				letter = true
			case r >= '0' && r <= '9' || r == '-' || r == '_':
			default:
				return false
			}
		}
	}
	return letter
}

// PQCheckCommand is the rewrap pqcheck command that tests a tls:// service,
// or "" when the location is not a plain tls://host:port: commands are
// only ever suggested for names that are safe to paste (review HR-3).
func PQCheckCommand(service string) string {
	rest, ok := strings.CutPrefix(service, "tls://")
	if !ok {
		return ""
	}
	host, port, err := net.SplitHostPort(rest)
	if err != nil || !ValidHost(host) {
		return ""
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return ""
	}
	return "rewrap pqcheck " + service
}
