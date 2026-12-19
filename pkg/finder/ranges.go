// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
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
				conn.Close()
				mu.Lock()
				f.Add(sources.Source{Type: j.hp.Proto, Location: j.hp.Proto + "://" + target, FoundBy: "range-probe", Labels: map[string]string{"range": j.cidr}})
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
	f.Note(fmt.Sprintf("ranges: tried %d addresses on %d ports", total, len(o.Ports)))
	return nil
}
