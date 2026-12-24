// SPDX-License-Identifier: FSL-1.1-ALv2

// Package cloudauth gets read-only access tokens for cloud APIs from the
// environment or the machine's cloud identity. It holds no keys and makes
// no change anywhere: the scanner's cloud inventory and the KMS providers
// share it, so rewrap-scanner needs no key-management code.
package cloudauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AzureDefaultToken reads AZURE_ACCESS_TOKEN or asks the managed identity endpoint.
func AzureDefaultToken(ctx context.Context) (string, error) {
	if t := os.Getenv("AZURE_ACCESS_TOKEN"); t != "" {
		return t, nil
	}
	return MetadataToken(ctx, "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net",
		map[string]string{"Metadata": "true"})
}

// AzureManagementToken reads AZURE_MANAGEMENT_TOKEN or asks the managed
// identity endpoint for an Azure Resource Manager token (used by the
// read-only Azure inventory).
func AzureManagementToken(ctx context.Context) (string, error) {
	if t := os.Getenv("AZURE_MANAGEMENT_TOKEN"); t != "" {
		return t, nil
	}
	return MetadataToken(ctx, "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F",
		map[string]string{"Metadata": "true"})
}

// GCPDefaultToken reads GOOGLE_OAUTH_ACCESS_TOKEN or asks the GCE metadata server.
func GCPDefaultToken(ctx context.Context) (string, error) {
	if t := os.Getenv("GOOGLE_OAUTH_ACCESS_TOKEN"); t != "" {
		return t, nil
	}
	return MetadataToken(ctx, "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
		map[string]string{"Metadata-Flavor": "Google"})
}

var (
	tokenMu    sync.Mutex // guards tokenCache and urlLocks
	tokenCache = map[string]cachedToken{}
	urlLocks   = map[string]*sync.Mutex{}
)

// metadataTimeout bounds one token request: a metadata endpoint that does
// not answer (off-cloud, or blocked) must not hang a scan.
var metadataTimeout = 15 * time.Second

// metadataClient talks to the link-local metadata endpoints directly: never
// through an HTTP proxy (the proxy would see the token), and without
// following redirects.
var metadataClient = &http.Client{
	Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 15 * time.Second,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// urlLock serializes fetches of one URL (so concurrent callers share one
// token) without making other URLs wait.
func urlLock(url string) *sync.Mutex {
	tokenMu.Lock()
	defer tokenMu.Unlock()
	l := urlLocks[url]
	if l == nil {
		l = &sync.Mutex{}
		urlLocks[url] = l
	}
	return l
}

func cached(url string) (string, bool) {
	tokenMu.Lock()
	defer tokenMu.Unlock()
	if c, ok := tokenCache[url]; ok && time.Now().Before(c.expires) {
		return c.token, true
	}
	return "", false
}

type cachedToken struct {
	token   string
	expires time.Time
}

// MetadataToken fetches a token from a cloud metadata endpoint and
// caches it until five minutes before it expires. The endpoints rate-limit:
// fetching a token for every KMS call throttles large migrations.
func MetadataToken(ctx context.Context, url string, headers map[string]string) (string, error) {
	if t, ok := cached(url); ok {
		return t, nil
	}
	l := urlLock(url)
	l.Lock()
	defer l.Unlock()
	if t, ok := cached(url); ok { // fetched while this caller waited
		return t, nil
	}
	ctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := metadataClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("no access token: set the token environment variable or run on the cloud with an identity (%w)", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var v struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(b, &v) != nil || v.AccessToken == "" {
		return "", fmt.Errorf("metadata token: HTTP %d", resp.StatusCode)
	}
	secs, _ := strconv.Atoi(strings.Trim(string(v.ExpiresIn), `"`))
	if secs <= 0 {
		secs = 300
	}
	ttl := time.Duration(secs)*time.Second - 5*time.Minute
	if ttl < 30*time.Second {
		ttl = time.Duration(secs) * time.Second / 2
	}
	tokenMu.Lock()
	tokenCache[url] = cachedToken{v.AccessToken, time.Now().Add(ttl)}
	tokenMu.Unlock()
	return v.AccessToken, nil
}

// GetJSON GETs url with a bearer token from token and decodes the JSON
// response into out. Error bodies are cut to 200 characters.
func GetJSON(ctx context.Context, c *http.Client, url string, token func(context.Context) (string, error), out any) error {
	if c == nil {
		c = http.DefaultClient
	}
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
