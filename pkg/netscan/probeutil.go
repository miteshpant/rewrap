package netscan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"unicode"

	"github.com/miteshpant/rewrap/pkg/algo"
)

// dial opens a TCP connection to the endpoint. When the target was pinned
// to an address (see pin), every probe of one scan reaches the same server,
// even behind round-robin DNS.
func dial(ctx context.Context, t Target) (net.Conn, error) {
	d := net.Dialer{Timeout: Timeout}
	host := t.Host
	if t.addr != "" {
		host = t.addr
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, t.Port))
}

// pin fixes the address a host name reaches, so the probes of one
// endpoint all go to the same server (round-robin DNS could otherwise send
// each to a different one), and the address can be recorded. It connects
// once with the ordinary dialer, which tries every address the name has
// (IPv6 and IPv4), and keeps the one that answered; nothing is sent.
func pin(ctx context.Context, t Target) (Target, error) {
	if t.addr != "" {
		return t, nil
	}
	if ip := net.ParseIP(t.Host); ip != nil {
		t.addr = ip.String()
		return t, nil
	}
	dctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	c, err := dial(dctx, t)
	if err != nil {
		return t, err
	}
	defer c.Close()
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		t.addr = a.IP.String()
	}
	return t, nil
}

// serverName is the name sent in SNI and checked against the certificate:
// the --sni override, else the host name (none for an IP address).
func (t Target) serverName() string {
	if t.SNI != "" {
		return t.SNI
	}
	if net.ParseIP(t.Host) == nil {
		return t.Host
	}
	return ""
}

// inconclusive reports whether a failed probe says nothing about what the
// server supports: the connection could not be made, or the server did not
// answer in time. A refusal (an alert, a closed connection) is an answer;
// these are not, so a probe that ends this way is "unknown", never "no".
func inconclusive(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return true
	}
	return false
}

// unreachable reports whether a connection could not be made at all.
func unreachable(err error) bool {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return true
	}
	var de *net.DNSError
	return errors.As(err, &de)
}

// printable makes text a remote server sent safe to put in a report: no
// control characters (terminal escapes, newlines that break CSV rows) and
// at most max bytes.
func printable(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "") + "…"
	}
	return s
}

// redactTarget removes credentials from a target as the user wrote it
// (tls+postgres://user:password@host), for reports and error messages.
func redactTarget(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		// Do not echo what could not be parsed: it may hold a password.
		if i := strings.Index(s, "://"); i >= 0 {
			if at := strings.LastIndex(s, "@"); at > i {
				return s[:i+3] + "REDACTED@" + s[at+1:]
			}
		}
		return s
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			switch strings.ToLower(k) {
			case "password", "pass", "pwd", "sslpassword", "token", "secret", "sslkey":
				q.Set(k, "REDACTED")
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// redactErr removes a target's credentials from an error message (url.Parse
// errors quote the whole input).
func redactErr(raw string, err error) string {
	msg := err.Error()
	u, perr := url.Parse(strings.TrimSpace(raw))
	if perr == nil && u.User != nil {
		if p, has := u.User.Password(); has && p != "" {
			for _, v := range []string{p, url.QueryEscape(p), url.PathEscape(p)} {
				msg = strings.ReplaceAll(msg, v, "REDACTED")
			}
		}
	}
	if perr != nil || strings.Contains(msg, raw) {
		msg = strings.ReplaceAll(msg, raw, redactTarget(raw))
	}
	return msg
}

// SSH banners: RFC 4253 limits the version line to 255 bytes. Servers may
// send other lines first; the probe reads at most sshMaxPreLines of them and
// sshMaxPreBytes in all, so a hostile server cannot make it buffer without
// bound.
const (
	sshMaxLine     = 1024
	sshMaxPreLines = 64
	sshMaxPreBytes = 32 * 1024
)

var errLongLine = errors.New("line too long")

// readLimitedLine reads one line of at most max bytes.
func readLimitedLine(br *bufio.Reader, max int) (string, error) {
	var b []byte
	for {
		c, err := br.ReadByte()
		if err != nil {
			if err == io.EOF && len(b) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return string(b), err
		}
		if c == '\n' {
			return string(b), nil
		}
		if len(b) >= max {
			return string(b), errLongLine
		}
		b = append(b, c)
	}
}

// readSSHBanner reads lines up to the server's "SSH-" version line.
func readSSHBanner(br *bufio.Reader) (string, error) {
	total := 0
	for i := 0; i <= sshMaxPreLines; i++ {
		line, err := readLimitedLine(br, sshMaxLine)
		total += len(line) + 1
		if err == errLongLine {
			if strings.HasPrefix(line, "SSH-") {
				return "", errors.New("ssh banner: version line longer than 1024 bytes")
			}
			return "", errors.New("ssh banner: a line before the version is longer than 1024 bytes")
		}
		if err != nil {
			return "", fmt.Errorf("ssh banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			return printable(line, 255), nil
		}
		if total > sshMaxPreBytes {
			break
		}
	}
	return "", errors.New("ssh: no version banner")
}

// sshHostKeyInfo classifies an SSH host key (signature) algorithm name.
// Certificates (…-cert-v01@openssh.com) are classified by the key they
// certify; security-key types by their curve. A name it does not know is
// reported for review rather than ignored, so an endpoint is never rated
// safe for lack of a recognised host key.
func sshHostKeyInfo(hk string) (algo.Info, bool) {
	if hk == "" {
		return algo.Info{}, false
	}
	base := hk
	for _, suf := range []string{"-cert-v01@openssh.com", "-cert-v00@openssh.com"} {
		base = strings.TrimSuffix(base, suf)
	}
	base = strings.TrimPrefix(base, "sk-")
	base = strings.TrimSuffix(base, "@openssh.com")
	if n, ok := sshHostKeys[base]; ok {
		return algo.Classify(n), true
	}
	switch base {
	case "ssh-rsa":
		return algo.Classify("RSA signature"), true
	case "ssh-dss":
		return algo.Classify("DSA"), true
	case "ssh-ed448":
		return algo.Classify("Ed448"), true
	}
	if strings.HasPrefix(base, "x509v3-") {
		switch {
		case strings.Contains(base, "rsa"):
			return algo.Classify("RSA signature"), true
		case strings.Contains(base, "ecdsa"):
			return algo.Classify("ECDSA"), true
		case strings.Contains(base, "ed25519"):
			return algo.Classify("Ed25519"), true
		case strings.Contains(base, "dss"):
			return algo.Classify("DSA"), true
		}
	}
	l := strings.ReplaceAll(strings.ToLower(base), "-", "")
	for _, pq := range []string{"mldsa", "slhdsa", "sphincs", "falcon", "fndsa", "dilithium"} {
		if strings.Contains(l, pq) {
			name := "ML-DSA"
			if !strings.Contains(l, "mldsa") && !strings.Contains(l, "dilithium") {
				name = "SLH-DSA"
				if strings.Contains(l, "falcon") || strings.Contains(l, "fndsa") {
					name = "FN-DSA"
				}
			}
			// A hybrid (for example ssh-mldsa44-ed25519) holds while the
			// post-quantum half does.
			return algo.Info{Name: name + " (SSH host key " + hk + ")", Kind: algo.Signature, Risk: algo.RiskNone}, true
		}
	}
	return algo.Info{Name: "SSH host key " + hk, Kind: algo.Signature, Risk: algo.RiskMedium,
		Advice: "Rewrap does not recognise this SSH host key algorithm, so it cannot say whether it is quantum-safe: check it by hand."}, true
}

// WithSNI returns a TLS target that sends name as its server name, unless
// the target already names one. SSH targets are returned unchanged.
func WithSNI(target, name string) string {
	if name == "" {
		return target
	}
	t, err := ParseTarget(target)
	if err != nil || t.Scheme != "tls" || t.SNI != "" {
		return target
	}
	s := strings.TrimSpace(target)
	if !strings.Contains(s, "://") {
		s = "tls://" + s
	}
	sep := "?"
	if strings.Contains(s, "?") {
		sep = "&"
	}
	return s + sep + "sni=" + url.QueryEscape(name)
}

// TargetLine reads one line of a targets file: blank lines and lines
// starting with # are skipped (ok=false), and a trailing " # comment" is
// removed.
func TargetLine(line string) (target string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	if i := strings.Index(line, " #"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	} else if i := strings.Index(line, "\t#"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	return line, line != ""
}

// RedactTarget removes credentials from a target for display.
func RedactTarget(s string) string { return redactTarget(s) }

// RedactError is err's message with the target's credentials removed.
func RedactError(target string, err error) string { return redactErr(target, err) }
