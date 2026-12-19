// SPDX-License-Identifier: FSL-1.1-ALv2

package k8sscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// KubeContext is one context of a kubeconfig: a cluster and the identity
// used for it. No credentials are read.
type KubeContext struct {
	Name    string
	Cluster string
	Server  string
	Current bool
}

// ParseContexts lists the contexts of a kubeconfig in JSON (what kubectl
// config view -o json prints), sorted by name.
func ParseContexts(data []byte) ([]KubeContext, error) {
	var kc struct {
		CurrentContext string `json:"current-context"`
		Contexts       []struct {
			Name    string `json:"name"`
			Context struct {
				Cluster string `json:"cluster"`
			} `json:"context"`
		} `json:"contexts"`
		Clusters []struct {
			Name    string `json:"name"`
			Cluster struct {
				Server string `json:"server"`
			} `json:"cluster"`
		} `json:"clusters"`
	}
	if err := json.Unmarshal(data, &kc); err != nil {
		return nil, fmt.Errorf("k8s: kubeconfig (JSON expected; kubectl config view -o json prints it): %w", err)
	}
	servers := map[string]string{}
	for _, c := range kc.Clusters {
		servers[c.Name] = c.Cluster.Server
	}
	var out []KubeContext
	for _, c := range kc.Contexts {
		if c.Name == "" {
			continue
		}
		out = append(out, KubeContext{Name: c.Name, Cluster: c.Context.Cluster, Server: servers[c.Context.Cluster], Current: c.Name == kc.CurrentContext})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Contexts lists every context of a kubeconfig: read directly when the file
// is JSON, otherwise through kubectl (which merges KUBECONFIG paths as it
// always does). kubeconfig may be empty for kubectl's default.
func Contexts(ctx context.Context, kubeconfig string) ([]KubeContext, error) {
	if kubeconfig != "" {
		if b, err := os.ReadFile(kubeconfig); err == nil && strings.HasPrefix(strings.TrimSpace(string(b)), "{") {
			return ParseContexts(b)
		}
	}
	cmd := exec.CommandContext(ctx, "kubectl", "config", "view", "-o", "json")
	cmd.Env = os.Environ()
	if kubeconfig != "" {
		cmd.Env = append(cmd.Env, "KUBECONFIG="+kubeconfig)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("k8s: kubectl was not found; install it, or pass a JSON kubeconfig")
		}
		return nil, fmt.Errorf("k8s: kubectl config view: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return ParseContexts(out)
}
