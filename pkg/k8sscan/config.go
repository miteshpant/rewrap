// SPDX-License-Identifier: FSL-1.1-ALv2

// Package k8sscan inventories the cryptography in a Kubernetes cluster
// through its API, read-only: certificates and keys in Secrets, Ingress TLS,
// cert-manager Certificates and Istio mutual-TLS policy. It never reports a
// secret's value, only what kind of key or certificate it holds.
package k8sscan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Config is how to reach one cluster.
type Config struct {
	Name       string // the context or "in-cluster", used in locations
	Server     string
	CA         []byte // PEM; empty: the system roots
	ServerName string
	Insecure   bool // insecure-skip-tls-verify from the kubeconfig
	Token      string
	ClientCert []byte // PEM
	ClientKey  []byte // PEM
	Exec       *ExecConfig
}

// ExecConfig runs a credential plugin, as kubectl does (aws eks get-token,
// gke-gcloud-auth-plugin, kubelogin).
type ExecConfig struct {
	APIVersion string   `json:"apiVersion"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
	Env        []envVar `json:"env"`
}

type envVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

const (
	saDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	// InCluster names the cluster an agent runs in.
	InCluster = "in-cluster"
)

// LoadInCluster reads the service account Kubernetes mounts into a pod.
func LoadInCluster() (*Config, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("k8s: not running in a cluster (KUBERNETES_SERVICE_HOST is not set)")
	}
	tok, err := os.ReadFile(saDir + "/token")
	if err != nil {
		return nil, fmt.Errorf("k8s: service account token: %w", err)
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("k8s: service account CA: %w", err)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return &Config{Name: InCluster, Server: "https://" + host + ":" + port, CA: ca, Token: strings.TrimSpace(string(tok))}, nil
}

// LoadKubectl asks kubectl for the context's settings (kubectl config view
// --minify --flatten), so kubeconfig merging, the current context and
// embedded certificates work exactly as for kubectl. kubeconfig and
// context are optional.
func LoadKubectl(ctx context.Context, kubeconfig, kubeContext string) (*Config, error) {
	args := []string{"config", "view", "--raw", "--minify", "--flatten", "-o", "json"}
	if kubeContext != "" {
		args = append(args, "--context", kubeContext)
	}
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	cmd.Env = os.Environ()
	if kubeconfig != "" {
		cmd.Env = append(cmd.Env, "KUBECONFIG="+kubeconfig)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("k8s: kubectl was not found; install it, or pass a JSON kubeconfig with --kubeconfig, or run in a cluster")
		}
		return nil, fmt.Errorf("k8s: kubectl config view: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return ParseKubeconfig(out, kubeContext)
}

// ParseKubeconfig reads a kubeconfig in JSON (what kubectl config view -o
// json prints) and returns the named or current context.
func ParseKubeconfig(data []byte, kubeContext string) (*Config, error) {
	var kc struct {
		CurrentContext string `json:"current-context"`
		Contexts       []struct {
			Name    string `json:"name"`
			Context struct {
				Cluster string `json:"cluster"`
				User    string `json:"user"`
			} `json:"context"`
		} `json:"contexts"`
		Clusters []struct {
			Name    string `json:"name"`
			Cluster struct {
				Server                   string `json:"server"`
				CertificateAuthorityData string `json:"certificate-authority-data"`
				CertificateAuthority     string `json:"certificate-authority"`
				Insecure                 bool   `json:"insecure-skip-tls-verify"`
				TLSServerName            string `json:"tls-server-name"`
			} `json:"cluster"`
		} `json:"clusters"`
		Users []struct {
			Name string `json:"name"`
			User struct {
				Token                 string          `json:"token"`
				TokenFile             string          `json:"tokenFile"`
				ClientCertificateData string          `json:"client-certificate-data"`
				ClientKeyData         string          `json:"client-key-data"`
				ClientCertificate     string          `json:"client-certificate"`
				ClientKey             string          `json:"client-key"`
				Exec                  *ExecConfig     `json:"exec"`
				AuthProvider          json.RawMessage `json:"auth-provider"`
			} `json:"user"`
		} `json:"users"`
	}
	if err := json.Unmarshal(data, &kc); err != nil {
		return nil, fmt.Errorf("k8s: kubeconfig (JSON expected; kubectl config view -o json prints it): %w", err)
	}
	name := kubeContext
	if name == "" {
		name = kc.CurrentContext
	}
	if name == "" && len(kc.Contexts) == 1 {
		name = kc.Contexts[0].Name
	}
	var clusterName, userName string
	found := false
	for _, c := range kc.Contexts {
		if c.Name == name {
			clusterName, userName, found = c.Context.Cluster, c.Context.User, true
		}
	}
	if !found {
		return nil, fmt.Errorf("k8s: context %q not found in the kubeconfig", name)
	}
	cfg := &Config{Name: name}
	for _, c := range kc.Clusters {
		if c.Name != clusterName {
			continue
		}
		cfg.Server, cfg.Insecure, cfg.ServerName = c.Cluster.Server, c.Cluster.Insecure, c.Cluster.TLSServerName
		var err error
		if cfg.CA, err = dataOrFile(c.Cluster.CertificateAuthorityData, c.Cluster.CertificateAuthority); err != nil {
			return nil, err
		}
	}
	if cfg.Server == "" {
		return nil, fmt.Errorf("k8s: cluster %q of context %q has no server", clusterName, name)
	}
	for _, u := range kc.Users {
		if u.Name != userName {
			continue
		}
		if len(u.User.AuthProvider) > 0 && string(u.User.AuthProvider) != "null" {
			return nil, errors.New("k8s: the kubeconfig uses an auth-provider, which kubectl has replaced with exec credential plugins; update it (for GKE, gke-gcloud-auth-plugin)")
		}
		cfg.Token, cfg.Exec = u.User.Token, u.User.Exec
		if cfg.Token == "" && u.User.TokenFile != "" {
			b, err := os.ReadFile(u.User.TokenFile)
			if err != nil {
				return nil, fmt.Errorf("k8s: token file: %w", err)
			}
			cfg.Token = strings.TrimSpace(string(b))
		}
		var err error
		if cfg.ClientCert, err = dataOrFile(u.User.ClientCertificateData, u.User.ClientCertificate); err != nil {
			return nil, err
		}
		if cfg.ClientKey, err = dataOrFile(u.User.ClientKeyData, u.User.ClientKey); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func dataOrFile(data, path string) ([]byte, error) {
	if data != "" {
		b, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return nil, fmt.Errorf("k8s: kubeconfig: %w", err)
		}
		return b, nil
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("k8s: kubeconfig: %w", err)
		}
		return b, nil
	}
	return nil, nil
}

// client is an HTTP client for the API server with the context's
// credentials; a credential plugin's token is cached until it expires.
type client struct {
	cfg  *Config
	http *http.Client
	mu   sync.Mutex
	tok  string
	exp  time.Time
}

func newClient(cfg *Config) (*client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if len(cfg.CA) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CA) {
			return nil, errors.New("k8s: the cluster's certificate authority is not valid PEM")
		}
		tc.RootCAs = pool
	}
	if cfg.Insecure {
		tc.InsecureSkipVerify = true //rewrap:ignore go-tls-insecure the kubeconfig asks for it, as kubectl honours it
	}
	c := &client{cfg: cfg}
	if len(cfg.ClientCert) > 0 {
		cert, err := tls.X509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("k8s: client certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	c.http = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment}}
	return c, nil
}

// token returns the bearer token, running the credential plugin if any.
func (c *client) token(ctx context.Context) (string, error) {
	if c.cfg.Exec == nil {
		return c.cfg.Token, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tok != "" && (c.exp.IsZero() || time.Until(c.exp) > time.Minute) {
		return c.tok, nil
	}
	ex := c.cfg.Exec
	api := ex.APIVersion
	if api == "" {
		api = "client.authentication.k8s.io/v1"
	}
	info, _ := json.Marshal(map[string]any{"apiVersion": api, "kind": "ExecCredential", "spec": map[string]any{"interactive": false}})
	cmd := exec.CommandContext(ctx, ex.Command, ex.Args...)
	cmd.Env = append(os.Environ(), "KUBERNETES_EXEC_INFO="+string(info))
	for _, e := range ex.Env {
		cmd.Env = append(cmd.Env, e.Name+"="+e.Value)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("k8s: credential plugin %s: %v: %s", ex.Command, err, strings.TrimSpace(stderr.String()))
	}
	var cred struct {
		Status struct {
			Token               string    `json:"token"`
			ExpirationTimestamp time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out, &cred); err != nil || cred.Status.Token == "" {
		return "", fmt.Errorf("k8s: credential plugin %s returned no token", ex.Command)
	}
	c.tok, c.exp = cred.Status.Token, cred.Status.ExpirationTimestamp
	return c.tok, nil
}

// errNotFound is a missing API (a CRD that is not installed).
var errNotFound = errors.New("not found")

// get GETs a path and decodes JSON.
func (c *client) get(ctx context.Context, path string, out any) error {
	tok, err := c.token(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(c.cfg.Server, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 404:
		return errNotFound
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		var st struct {
			Message string `json:"message"`
		}
		json.NewDecoder(resp.Body).Decode(&st)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, st.Message)
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 256<<20)).Decode(out)
}

// API is a minimal client for the cluster API, for the callers that change
// something (cert-manager reissue). The scanner itself only reads.
type API struct{ c *client }

// NewAPI returns a client for the cluster.
func NewAPI(cfg *Config) (*API, error) {
	c, err := newClient(cfg)
	if err != nil {
		return nil, err
	}
	return &API{c}, nil
}

// ErrNotFound is returned for a missing object or API.
var ErrNotFound = errNotFound

// Get GETs a path and decodes JSON into out.
func (a *API) Get(ctx context.Context, path string, out any) error { return a.c.get(ctx, path, out) }

// MergePatch applies a JSON merge patch (RFC 7386) to a path.
func (a *API) MergePatch(ctx context.Context, path string, patch any) error {
	body, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	tok, err := a.c.token(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "PATCH", strings.TrimRight(a.c.cfg.Server, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	req.Header.Set("Accept", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := a.c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return errNotFound
	}
	if resp.StatusCode/100 != 2 {
		var st struct {
			Message string `json:"message"`
		}
		json.NewDecoder(resp.Body).Decode(&st)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, st.Message)
	}
	return nil
}
