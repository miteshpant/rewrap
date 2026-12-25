// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Message is one turn of a conversation with a model.
type Message struct {
	Role    string `json:"role"` // user or assistant
	Content string `json:"content"`
}

// Model answers a conversation. Every implementation gets only text that
// has already been redacted (redact.go).
type Model interface {
	Complete(ctx context.Context, system string, msgs []Message) (string, error)
	Name() string
}

// ModelConfig chooses a model. There is no default: without one, only
// the rules run.
type ModelConfig struct {
	// API is "openai" (the chat completions API that vLLM, Ollama,
	// LM Studio, llama.cpp and most hosted services offer) or "anthropic".
	API string
	// URL is the API's base, e.g. http://localhost:11434/v1 for Ollama.
	URL   string
	Model string
	// Key is sent only to URL. From the environment, never a flag.
	Key       string
	MaxTokens int
	Timeout   time.Duration
	Client    *http.Client
}

// ErrNoModel means no model is configured.
var ErrNoModel = errors.New("no model configured")

// NewModel returns the model a configuration names.
func NewModel(c ModelConfig) (Model, error) {
	if c.Model == "" || c.URL == "" {
		return nil, ErrNoModel
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("model URL %q: want http(s)://host[:port]/path", c.URL)
	}
	// A key over plain HTTP to another machine would cross the network in
	// the clear: only a local model may use http with a key.
	if c.Key != "" && u.Scheme == "http" && !isLocal(u.Hostname()) {
		return nil, fmt.Errorf("model URL %s: an API key is only sent over https (or http to this machine)", c.URL)
	}
	if c.MaxTokens == 0 {
		c.MaxTokens = 8192
	}
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Minute
	}
	if c.Client == nil {
		c.Client = &http.Client{Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the model API redirected: not followed, so the key stays with the configured URL")
		}}
	}
	switch c.API {
	case "", "openai":
		c.API = "openai"
		return &chatModel{c}, nil
	case "anthropic":
		return &anthropicModel{c}, nil
	}
	return nil, fmt.Errorf("model API %q: openai or anthropic", c.API)
}

func isLocal(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

func post(ctx context.Context, c ModelConfig, path string, hdr map[string]string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return fmt.Errorf("model API: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		// The body may echo the request: keep it short and never the key.
		msg := string(raw)
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		if c.Key != "" {
			msg = strings.ReplaceAll(msg, c.Key, "[key]")
		}
		return fmt.Errorf("model API: HTTP %d: %s", resp.StatusCode, msg)
	}
	return json.Unmarshal(raw, out)
}

type chatModel struct{ c ModelConfig }

func (m *chatModel) Name() string { return m.c.Model }

func (m *chatModel) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	all := append([]Message{{Role: "system", Content: system}}, msgs...)
	hdr := map[string]string{}
	if m.c.Key != "" {
		hdr["Authorization"] = "Bearer " + m.c.Key
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	err := post(ctx, m.c, "/chat/completions", hdr, map[string]any{
		"model": m.c.Model, "messages": all, "temperature": 0, "max_tokens": m.c.MaxTokens,
	}, &out)
	if err != nil {
		return "", err
	}
	if len(out.Choices) == 0 {
		return "", errors.New("model API: no answer")
	}
	return out.Choices[0].Message.Content, nil
}

type anthropicModel struct{ c ModelConfig }

func (m *anthropicModel) Name() string { return m.c.Model }

func (m *anthropicModel) Complete(ctx context.Context, system string, msgs []Message) (string, error) {
	hdr := map[string]string{"anthropic-version": "2023-06-01"}
	if m.c.Key != "" {
		hdr["x-api-key"] = m.c.Key
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	err := post(ctx, m.c, "/v1/messages", hdr, map[string]any{
		"model": m.c.Model, "system": system, "messages": msgs, "max_tokens": m.c.MaxTokens, "temperature": 0,
	}, &out)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	if sb.Len() == 0 {
		return "", errors.New("model API: no answer")
	}
	return sb.String(), nil
}
