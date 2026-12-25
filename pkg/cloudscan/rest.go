package cloudscan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TokenFunc returns a bearer token for a cloud API.
type TokenFunc func(context.Context) (string, error)

// getJSON GETs url with a bearer token and decodes the JSON response.
func getJSON(ctx context.Context, c *http.Client, url string, token TokenFunc, out any) error {
	tok, err := token(ctx)
	if err != nil {
		return fmt.Errorf("token: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200] + "…"
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return json.Unmarshal(body, out)
}

// orDefault returns the client to use for API calls. It never follows a
// redirect to another host or from https to http: the bearer token must
// reach only the host it was meant for.
func orDefault(c *http.Client) *http.Client {
	if c == nil {
		c = http.DefaultClient
	}
	cc := *c
	prev := c.CheckRedirect
	cc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && (req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme) {
			return fmt.Errorf("redirect to %s://%s not followed (the token is only sent to %s)", req.URL.Scheme, req.URL.Host, via[0].URL.Host)
		}
		if prev != nil {
			return prev(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return &cc
}

// sameOrigin reports whether link is on the same scheme and host as base:
// links a server returns (nextLink, key IDs) are followed with the token
// only when they stay there.
func sameOrigin(base, link string) bool {
	b, err1 := url.Parse(base)
	l, err2 := url.Parse(link)
	return err1 == nil && err2 == nil && l.Scheme == b.Scheme && strings.EqualFold(l.Host, b.Host) && l.User == nil
}
