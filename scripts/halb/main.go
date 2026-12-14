// Command halb is a minimal load balancer for the high-availability test
// (scripts/test-ha.sh): it sends each request to the next healthy server in
// turn, health-checks /healthz every second, and when a server refuses the
// connection it marks it down and sends the request to the next one, as
// cloud load balancers do. It is a test tool, not for production.
//
//	go run ./scripts/halb -listen 127.0.0.1:18500 http://127.0.0.1:18501 http://127.0.0.1:18502
package main

import (
	"bytes"
	"flag"
	"io"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

type backend struct {
	url     string
	healthy atomic.Bool
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18500", "address to listen on")
	flag.Parse()
	var bs []*backend
	for _, u := range flag.Args() {
		bs = append(bs, &backend{url: u})
	}
	probe := &http.Client{Timeout: time.Second}
	check := func() {
		for _, b := range bs {
			resp, err := probe.Get(b.url + "/healthz")
			ok := err == nil && resp.StatusCode == 200
			if resp != nil {
				resp.Body.Close()
			}
			if b.healthy.Swap(ok) != ok {
				log.Printf("%s healthy=%v", b.url, ok)
			}
		}
	}
	check()
	go func() {
		for range time.Tick(time.Second) {
			check()
		}
	}()
	client := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var next atomic.Uint64
	log.Fatal(http.ListenAndServe(*listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		start := next.Add(1)
		for i := range bs {
			b := bs[(start+uint64(i))%uint64(len(bs))]
			if !b.healthy.Load() {
				continue
			}
			req, _ := http.NewRequestWithContext(r.Context(), r.Method, b.url+r.URL.RequestURI(), bytes.NewReader(body))
			req.Header = r.Header.Clone()
			resp, err := client.Do(req)
			if err != nil {
				// Not delivered (refused, reset): this server is down.
				b.healthy.Store(false)
				log.Printf("%s down: %v", b.url, err)
				continue
			}
			for k, v := range resp.Header {
				w.Header()[k] = v
			}
			w.WriteHeader(resp.StatusCode)
			io.Copy(w, resp.Body)
			resp.Body.Close()
			return
		}
		http.Error(w, "no healthy server", http.StatusBadGateway)
	})))
}
