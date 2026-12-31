// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"io"
	"net"
	"time"
)

// startMiddlebox forwards to backend but drops a connection whose first
// client flight is over limit bytes, like a firewall or proxy that
// mishandles a ClientHello split across TCP segments: classical
// handshakes pass, the larger post-quantum one does not. It is the
// corpus's "branch office path" for pqcheck.
func startMiddlebox(backend string, limit int) (addr string, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Read the client's first flight: what arrives before a
				// short pause.
				c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				buf := make([]byte, 64<<10)
				n := 0
				for n < len(buf) {
					m, err := c.Read(buf[n:])
					n += m
					if n > limit {
						return // drop the connection
					}
					if err != nil {
						break
					}
				}
				c.SetReadDeadline(time.Time{})
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				b.Write(buf[:n])
				go io.Copy(c, b)
				io.Copy(b, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }, nil
}
