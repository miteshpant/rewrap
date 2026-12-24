package netscan

// STARTTLS for mail and directory protocols: the server answers in its own
// protocol first, then the client asks it to start TLS.
//
//   - SMTP (tls+smtp://, port 25; 587 for submission): EHLO, then STARTTLS
//     if the server lists it.
//   - IMAP (tls+imap://, port 143): a STARTTLS command.
//   - POP3 (tls+pop3://, port 110): STLS.
//   - LDAP (tls+ldap://, port 389): the StartTLS extended operation.
//
// No credentials are needed or sent.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

func mailOrDirectory(proto string) bool {
	switch proto {
	case "smtp", "imap", "pop3", "ldap":
		return true
	}
	return false
}

// maxReply bounds what a server may send before TLS starts.
const maxReply = 16 * 1024

// startTLSText runs a STARTTLS exchange on conn. It reads byte by byte, so
// nothing after the server's last reply line is consumed: the TLS
// handshake starts exactly where the server's TLS starts.
func startTLSText(conn net.Conn, proto string) (string, error) {
	lr := &lineReader{r: conn}
	send := func(s string) error { _, err := io.WriteString(conn, s); return err }
	switch proto {
	case "smtp":
		greeting, err := lr.smtpReply()
		if err != nil {
			return "", fmt.Errorf("smtp: %w", err)
		}
		if !strings.HasPrefix(greeting, "220") {
			return "", fmt.Errorf("smtp: unexpected greeting %q (is this SMTP?)", printable(greeting, 80))
		}
		info := printable(strings.TrimSpace(strings.TrimPrefix(firstLine(greeting), "220")), 120)
		if err := send("EHLO rewrap-probe.invalid\r\n"); err != nil {
			return info, err
		}
		ehlo, err := lr.smtpReply()
		if err != nil {
			return info, fmt.Errorf("smtp: %w", err)
		}
		if !strings.HasPrefix(ehlo, "250") {
			return info, fmt.Errorf("smtp: EHLO refused: %q", printable(firstLine(ehlo), 80))
		}
		if !strings.Contains(strings.ToUpper(ehlo), "STARTTLS") {
			return info, errNoTLS
		}
		if err := send("STARTTLS\r\n"); err != nil {
			return info, err
		}
		r, err := lr.smtpReply()
		if err != nil {
			return info, fmt.Errorf("smtp: %w", err)
		}
		if !strings.HasPrefix(r, "220") {
			return info, fmt.Errorf("smtp: STARTTLS refused: %q", printable(firstLine(r), 80))
		}
		return info, nil
	case "imap":
		greeting, err := lr.line()
		if err != nil {
			return "", fmt.Errorf("imap: %w", err)
		}
		if !strings.HasPrefix(greeting, "* OK") && !strings.HasPrefix(greeting, "* PREAUTH") {
			return "", fmt.Errorf("imap: unexpected greeting %q (is this IMAP?)", printable(greeting, 80))
		}
		if err := send("a1 STARTTLS\r\n"); err != nil {
			return "", err
		}
		for i := 0; i < 50; i++ {
			l, err := lr.line()
			if err != nil {
				return "", fmt.Errorf("imap: %w", err)
			}
			switch {
			case strings.HasPrefix(l, "a1 OK"):
				return "", nil
			case strings.HasPrefix(l, "a1 "):
				return "", errNoTLS // BAD or NO: STARTTLS not offered
			}
		}
		return "", errors.New("imap: no answer to STARTTLS")
	case "pop3":
		greeting, err := lr.line()
		if err != nil {
			return "", fmt.Errorf("pop3: %w", err)
		}
		if !strings.HasPrefix(greeting, "+OK") {
			return "", fmt.Errorf("pop3: unexpected greeting %q (is this POP3?)", printable(greeting, 80))
		}
		if err := send("STLS\r\n"); err != nil {
			return "", err
		}
		l, err := lr.line()
		if err != nil {
			return "", fmt.Errorf("pop3: %w", err)
		}
		if !strings.HasPrefix(l, "+OK") {
			return "", errNoTLS
		}
		return "", nil
	case "ldap":
		return "", ldapStartTLS(conn)
	}
	return "", fmt.Errorf("netscan: unknown protocol %q", proto)
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(l)
}

// lineReader reads CRLF lines one byte at a time, bounded in total.
type lineReader struct {
	r    io.Reader
	read int
}

func (l *lineReader) line() (string, error) {
	var b []byte
	one := make([]byte, 1)
	for {
		if l.read >= maxReply {
			return "", errors.New("server sent too much before TLS")
		}
		if _, err := io.ReadFull(l.r, one); err != nil {
			return string(b), err
		}
		l.read++
		if one[0] == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		b = append(b, one[0])
	}
}

// smtpReply reads a possibly multi-line SMTP reply ("250-…" lines, then
// "250 …").
func (l *lineReader) smtpReply() (string, error) {
	var lines []string
	for i := 0; i < 100; i++ {
		s, err := l.line()
		if err != nil {
			return strings.Join(lines, "\n"), err
		}
		lines = append(lines, s)
		if len(s) < 4 || s[3] != '-' {
			return strings.Join(lines, "\n"), nil
		}
	}
	return "", errors.New("reply too long")
}

// ldapStartTLSRequest is an LDAPMessage (message ID 1) holding an
// ExtendedRequest for StartTLS (RFC 4511 4.14, OID 1.3.6.1.4.1.1466.20037).
var ldapStartTLSRequest = append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, "1.3.6.1.4.1.1466.20037"...)

func ldapStartTLS(conn net.Conn) error {
	if _, err := conn.Write(ldapStartTLSRequest); err != nil {
		return err
	}
	br := bufio.NewReaderSize(conn, 16) // small: read only the response
	tag, err := br.ReadByte()
	if err != nil {
		return fmt.Errorf("ldap: %w", err)
	}
	if tag != 0x30 {
		return fmt.Errorf("ldap: unexpected answer 0x%02x (is this LDAP?)", tag)
	}
	n, err := berLength(br)
	if err != nil || n < 7 || n > 4096 {
		return errors.New("ldap: malformed StartTLS response")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return fmt.Errorf("ldap: %w", err)
	}
	if br.Buffered() > 0 {
		return errors.New("ldap: unexpected data before TLS")
	}
	// messageID, then the ExtendedResponse [APPLICATION 24] whose first
	// element is the resultCode (ENUMERATED).
	i := 0
	if body[i] != 0x02 || int(body[i+1])+2 > len(body) {
		return errors.New("ldap: malformed StartTLS response")
	}
	i += 2 + int(body[i+1])
	if i+2 > len(body) || body[i] != 0x78 {
		return errors.New("ldap: no StartTLS response")
	}
	i++
	// skip the response's length
	if body[i]&0x80 != 0 {
		i += 1 + int(body[i]&0x7f)
	} else {
		i++
	}
	if i+3 > len(body) || body[i] != 0x0a || body[i+1] != 1 {
		return errors.New("ldap: malformed StartTLS response")
	}
	if code := body[i+2]; code != 0 {
		return errNoTLS // protocolError (2) or unavailable: StartTLS not offered
	}
	return nil
}

func berLength(br *bufio.Reader) (int, error) {
	b, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	if b&0x80 == 0 {
		return int(b), nil
	}
	k := int(b & 0x7f)
	if k == 0 || k > 2 {
		return 0, errors.New("bad length")
	}
	n := 0
	for j := 0; j < k; j++ {
		c, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		n = n<<8 | int(c)
	}
	return n, nil
}
