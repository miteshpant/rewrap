// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miteshpant/rewrap/pkg/sources"
)

// RangeOptions tune a range probe.
type RangeOptions struct {
	Ports    []HostPort    // what to try on each address
	Rate     int           // connection attempts per second, at most (default 100)
	Timeout  time.Duration // per attempt (default 2s)
	MaxHosts int           // refuse ranges larger than this in total (default 65,536)
	Workers  int           // concurrent attempts (default 64)
	// Listen is how long to wait, after connecting, for a server that
	// speaks first (SSH and SMTP do; TLS servers wait). Default 500ms.
	Listen time.Duration
}

// maxRate caps --rate: beyond it the attempt interval would round to zero.
const maxRate = 1_000_000

// sniff listens on a fresh connection without sending anything and says
// what the service is, as far as can be told: "ssh" for an SSH banner,
// "silent" when the server sends nothing (as a TLS server does), or
// "other" with what it sent.
func sniff(conn net.Conn, wait time.Duration) (kind, said string) {
	conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 256)
	n, _ := io.ReadAtLeast(conn, buf, 4)
	b := buf[:n]
	switch {
	case n == 0:
		return "silent", ""
	case bytes.HasPrefix(b, []byte("SSH-")):
		return "ssh", ""
	case n < 4 && bytes.HasPrefix([]byte("SSH-"), b):
		return "silent", "" // a banner that had not finished arriving
	}
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return '.'
		}
		return r
	}, string(b))
	if len(clean) > 40 {
		clean = clean[:40]
	}
	return "other", clean
}

// Ranges finds TLS and SSH services in IP ranges that no inventory covers.
// It is the one discovery that connects to anything, so it runs only when
// asked: each attempt opens a TCP connection to an address inside the
// ranges given, sends nothing, and closes it. Attempts are rate-limited, and
// ranges larger than MaxHosts addresses in total are refused.
func (f *Finder) Ranges(ctx context.Context, cidrs []string, o RangeOptions) error {
	if o.Rate <= 0 {
		o.Rate = 100
	}
	if o.Rate > maxRate {
		o.Rate = maxRate
	}
	if o.Listen <= 0 {
		o.Listen = 500 * time.Millisecond
	}
	if o.Listen > o.Timeout && o.Timeout > 0 {
		o.Listen = o.Timeout
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Second
	}
	if o.MaxHosts <= 0 {
		o.MaxHosts = 65536
	}
	if o.Workers <= 0 {
		o.Workers = 64
	}
	if len(o.Ports) == 0 {
		return fmt.Errorf("ranges: no ports to try")
	}
	var prefixes []netip.Prefix
	total := 0
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			if a, aerr := netip.ParseAddr(c); aerr == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			} else {
				return fmt.Errorf("ranges: %q is not a CIDR range or address", c)
			}
		}
		p = p.Masked()
		bits := p.Addr().BitLen() - p.Bits()
		if bits > 30 || total+(1<<bits) > o.MaxHosts {
			return fmt.Errorf("ranges: %s and the ranges before it hold more than %d addresses; probe smaller ranges or raise the limit", p, o.MaxHosts)
		}
		total += 1 << bits
		prefixes = append(prefixes, p)
	}
	type job struct {
		addr netip.Addr
		hp   HostPort
		cidr string
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var wg sync.WaitGroup
	tick := time.NewTicker(time.Second / time.Duration(o.Rate))
	defer tick.Stop()
	d := net.Dialer{Timeout: o.Timeout}
	for i := 0; i < o.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				target := net.JoinHostPort(j.addr.String(), strconv.Itoa(j.hp.Port))
				conn, err := d.DialContext(ctx, "tcp", target)
				if err != nil {
					continue
				}
				// Nothing is sent: only what the server says on its own.
				kind, said := sniff(conn, o.Listen)
				conn.Close()
				proto, labels := j.hp.Proto, map[string]string{"range": j.cidr}
				switch {
				case kind == "ssh":
					proto, labels["detected"] = "ssh", "SSH banner"
				case kind == "other":
					mu.Lock()
					f.Skip(fmt.Sprintf("%s://%s: port open, but the server spoke first and not %s (%q): not listed", j.hp.Proto, target, strings.ToUpper(j.hp.Proto), said))
					mu.Unlock()
					continue
				default:
					// TLS servers wait for the client, so an open, silent port
					// is listed, but it is not confirmed to be TLS (or SSH).
					labels["detected"] = "open port only; " + strings.ToUpper(j.hp.Proto) + " not confirmed"
				}
				mu.Lock()
				f.Add(sources.Source{Type: proto, Location: proto + "://" + target, FoundBy: "range-probe", Labels: labels})
				mu.Unlock()
			}
		}()
	}
	stopped := false
feed:
	for _, p := range prefixes {
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			for _, hp := range o.Ports {
				select {
				case <-ctx.Done():
					stopped = true
					break feed
				case <-tick.C:
				}
				jobs <- job{a, hp, p.String()}
			}
			if !a.Next().IsValid() {
				break
			}
		}
	}
	close(jobs)
	wg.Wait()
	if stopped {
		f.Skip("ranges: stopped before every address was tried")
	}
	addrs, ports := "addresses", "ports"
	if total == 1 {
		addrs = "address"
	}
	if len(o.Ports) == 1 {
		ports = "port"
	}
	f.Note(fmt.Sprintf("ranges: tried %d %s on %d %s", total, addrs, len(o.Ports), ports))
	return nil
}
