// SPDX-License-Identifier: FSL-1.1-ALv2

package demo

import (
	"fmt"
	"strings"
	"time"
)

// TrafficLog is three days of a Zeek ssl.log for the demo, with numbers
// known in advance (rewrap traffic --coverage shows them):
//
//   - an office network (10.10.0.0/24) on post-quantum key exchange to a
//     customer portal and, more each day, to a public API;
//   - a branch network (10.20.4.0/24) whose post-quantum handshakes to the
//     portal fail behind a middlebox, then succeed classical: a path that
//     may drop the larger handshake;
//   - a legacy service only ever reached classical, from 172.16.8.0/24.
//
// In all: 321 connections, 182 post-quantum (56.7%), 36 failed handshakes,
// one suspect path. Dates start on start (UTC, at midnight).
func TrafficLog(start time.Time) []byte {
	var b strings.Builder
	b.WriteString("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tssl\n")
	b.WriteString("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\tresumed\testablished\n")
	b.WriteString("#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tstring\tbool\tbool\n")
	day0 := start.UTC().Truncate(24 * time.Hour)
	n := 0
	for day := 0; day < 3; day++ {
		t := day0.Add(time.Duration(day)*24*time.Hour + 8*time.Hour)
		add := func(client, server, sni, curve string, established bool) {
			t = t.Add(37 * time.Second)
			n++
			est, cipher := "T", "TLS_AES_128_GCM_SHA256"
			if !established {
				est, curve, cipher = "F", "-", "-"
			}
			fmt.Fprintf(&b, "%d.%06d\tC%08d\t%s\t%d\t%s\t443\tTLSv13\t%s\t%s\t%s\tF\t%s\n",
				t.Unix(), 0, n, client, 40000+n%20000, server, cipher, curve, sni, est)
		}
		for i := 0; i < 40; i++ {
			add(fmt.Sprintf("10.10.0.%d", i%50+1), "192.0.2.10", "portal.example.com", "X25519MLKEM768", true)
		}
		every := []int{2, 3, 10}[day] // the API's classical share falls each day
		for i := 0; i < 30; i++ {
			curve := "X25519MLKEM768"
			if i%every == 0 {
				curve = "x25519"
			}
			add(fmt.Sprintf("10.10.0.%d", i%50+1), "192.0.2.11", "api.example.com", curve, true)
		}
		for i := 0; i < 12; i++ {
			c := fmt.Sprintf("10.20.4.%d", i%9+1)
			add(c, "192.0.2.10", "portal.example.com", "", false)
			add(c, "192.0.2.10", "portal.example.com", "x25519", true)
		}
		for i := 0; i < 25; i++ {
			add(fmt.Sprintf("172.16.8.%d", i%20+1), "192.0.2.12", "legacy.example.com", "secp256r1", true)
		}
	}
	return []byte(b.String())
}
