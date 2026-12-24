package netscan

// TLS on database connections. PostgreSQL and MySQL start TLS inside their
// own protocol, before authentication, so a plain TLS probe cannot reach
// them; these targets speak the protocol's opening first:
//
//   - PostgreSQL: the client sends an SSLRequest and the server answers S
//     (TLS follows) or N (no TLS).
//   - MySQL and MariaDB: the server's greeting says whether it supports
//     TLS (CLIENT_SSL); the client answers with an SSL request packet and
//     TLS follows.
//
// No credentials are needed or sent.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/algo"
	"github.com/miteshpant/rewrap/pkg/scan"
)

// errNoTLS means the database server does not offer TLS.
var errNoTLS = errors.New("the server does not offer TLS")

// startTLS runs a database protocol's opening on conn, up to where the TLS
// handshake begins. info returns what the server said about itself.
func startTLS(conn net.Conn, proto string) (info string, err error) {
	switch proto {
	case "postgres":
		// SSLRequest: length 8, code 80877103.
		if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
			return "", err
		}
		b := make([]byte, 1)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", fmt.Errorf("postgres: %w", err)
		}
		switch b[0] {
		case 'S':
			return "", nil
		case 'N':
			return "", errNoTLS
		}
		return "", fmt.Errorf("postgres: unexpected answer %q to SSLRequest (is this PostgreSQL?)", b[0])
	case "mysql":
		r := bufio.NewReader(conn)
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return "", fmt.Errorf("mysql: %w", err)
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		if n < 1 || n > 1<<16 {
			return "", errors.New("mysql: implausible greeting (is this MySQL?)")
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			return "", fmt.Errorf("mysql: %w", err)
		}
		if p[0] == 0xff {
			msg := ""
			if len(p) > 3 {
				msg = string(p[3:])
			}
			return "", fmt.Errorf("mysql: the server refused the connection: %s", printable(strings.TrimLeft(msg, "#0123456789HY"), 200))
		}
		if p[0] != 10 {
			return "", fmt.Errorf("mysql: protocol version %d not supported", p[0])
		}
		end := 1
		for end < len(p) && p[end] != 0 {
			end++
		}
		version := string(p[1:end])
		// after the version: connection id (4), auth data (8), filler (1), capability flags (2)
		off := end + 1 + 4 + 8 + 1
		if off+2 > len(p) {
			return version, errors.New("mysql: greeting too short")
		}
		caps := uint32(binary.LittleEndian.Uint16(p[off:]))
		const clientSSL, protocol41, secureConn, longPassword = 0x0800, 0x0200, 0x8000, 0x0001
		if caps&clientSSL == 0 {
			return version, errNoTLS
		}
		req := make([]byte, 4+32)
		req[0], req[3] = 32, 1 // length 32, sequence 1
		binary.LittleEndian.PutUint32(req[4:], clientSSL|protocol41|secureConn|longPassword)
		binary.LittleEndian.PutUint32(req[8:], 1<<24) // max packet
		req[12] = 0x21                                // utf8_general_ci
		if _, err := conn.Write(req); err != nil {
			return version, err
		}
		if r.Buffered() > 0 {
			return version, errors.New("mysql: unexpected data before TLS")
		}
		return version, nil
	case "smtp", "imap", "pop3", "ldap":
		return startTLSText(conn, proto)
	}
	return "", fmt.Errorf("netscan: unknown database protocol %q", proto)
}

// noTLSFinding reports a database server that does not offer TLS.
func noTLSFinding(t Target, info string, o scan.Options) *scan.Finding {
	f := &scan.Finding{Location: t.String(), Format: FormatTLS, Migrate: scan.MigrateManual, Labels: map[string]string{"protocol": t.Proto, "tls": "no"}}
	if info != "" {
		f.Labels["server"] = info
	}
	if mailOrDirectory(t.Proto) {
		f.Algorithms = append(f.Algorithms, algo.Info{Name: "No TLS (plaintext " + t.Proto + ")", Kind: algo.Protocol, Risk: algo.RiskHigh,
			Advice: fmt.Sprintf("The %s server does not offer STARTTLS: messages and credentials cross the network in the clear. Enable STARTTLS on the server, and require it from clients.", strings.ToUpper(t.Proto))})
		f.Detail = "STARTTLS not offered: traffic is plaintext"
		return f.Finalize(o)
	}
	f.Algorithms = append(f.Algorithms, algo.Info{Name: "No TLS (plaintext " + t.Proto + ")", Kind: algo.Protocol, Risk: algo.RiskHigh,
		Advice: fmt.Sprintf("The %s server does not offer TLS: queries, results and credentials cross the network in the clear. Enable TLS on the server (PostgreSQL: ssl = on; MySQL/MariaDB: ssl_cert and ssl_key, require_secure_transport = ON) and require it in clients (sslmode=verify-full, ssl-mode=VERIFY_IDENTITY).", t.Proto)})
	f.Detail = "TLS not offered: traffic is plaintext"
	return f.Finalize(o)
}

// DatabaseTarget returns the TLS target for a postgres:// or mysql://
// location (the database server the column scan connects to), or false
// for other locations and Unix sockets.
func DatabaseTarget(loc string) (Target, bool) {
	u, err := url.Parse(loc)
	if err != nil || u.Hostname() == "" {
		return Target{}, false
	}
	t := Target{Scheme: "tls", Host: u.Hostname(), Port: u.Port()}
	switch u.Scheme {
	case "postgres", "postgresql":
		t.Proto = "postgres"
		if t.Port == "" {
			t.Port = "5432"
		}
	case "mysql":
		t.Proto = "mysql"
		if t.Port == "" {
			t.Port = "3306"
		}
	default:
		return Target{}, false
	}
	return t, true
}

// AddDatabaseTLS probes the TLS of the database server behind a column
// scan's location and adds the finding to its result.
func AddDatabaseTLS(ctx context.Context, res *scan.Result, loc string, o scan.Options) {
	t, ok := DatabaseTarget(loc)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 4*Timeout)
	defer cancel()
	res.Summary.Objects++
	f, err := Probe(ctx, t, o)
	if err != nil {
		res.AddError(fmt.Sprintf("%s: TLS check: %v", t, err))
	} else {
		res.Add(*f, algo.RiskNone)
	}
	res.Finish()
}

// dbInfo reads what a MySQL server says about itself (its version);
// PostgreSQL says nothing before authentication.
func dbInfo(ctx context.Context, t Target) string {
	if t.Proto != "mysql" && t.Proto != "smtp" { // an SMTP server names itself in its greeting
		return ""
	}
	c, err := dial(ctx, t)
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(Timeout))
	v, _ := startTLS(c, t.Proto)
	return printable(v, 120)
}
