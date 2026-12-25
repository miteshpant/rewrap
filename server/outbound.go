// SPDX-License-Identifier: FSL-1.1-ALv2

package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Outbound requests to addresses people enter in the browser (a ticket
// tracker's site, alert webhooks) are made by the server, from inside its
// network. A server that serves several organizations (an MSP's) must not
// let one organization's administrators reach the provider's internal
// network that way (review SRV-12): with Config.PublicOutbound set, those
// requests go only to public internet addresses.

// PublicOutboundOnly reports whether requests to addresses entered in the
// browser may reach only public internet addresses.
func (s *Server) PublicOutboundOnly() bool { return s.cfg.PublicOutbound }

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// PublicIP reports whether ip is a public internet address: not loopback,
// private, link-local, shared (100.64.0.0/10), unspecified or multicast.
func PublicIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || cgnat.Contains(ip))
}

// resolveIP looks hosts up; tests replace it.
var resolveIP = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// PublicOnlyDial dials only public internet addresses: the host is looked
// up once, every address it has is checked, and the one checked is dialled.
func PublicOnlyDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := resolveIP(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s does not resolve", host)
	}
	for _, ip := range ips {
		if !PublicIP(ip) {
			return nil, fmt.Errorf("%s is %s, not a public internet address: this server reaches only public addresses for settings entered in the browser", host, ip)
		}
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
}

// OutboundClient returns the HTTP client for requests to an address entered
// in the browser: one that reaches only public addresses when
// PublicOutboundOnly, else nil (the caller's default).
func (s *Server) OutboundClient(timeout time.Duration) *http.Client {
	if !s.cfg.PublicOutbound {
		return nil
	}
	// No proxy: the address checked must be the one dialled.
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, DialContext: PublicOnlyDial, ForceAttemptHTTP2: true}}
}
