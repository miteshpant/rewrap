// SPDX-License-Identifier: FSL-1.1-ALv2

package finder

import (
	"context"
	"fmt"
	"net/url"

	"github.com/miteshpant/rewrap/pkg/k8sscan"
	"github.com/miteshpant/rewrap/pkg/sources"
)

// Kubernetes adds one k8s source per context of a kubeconfig, or only the
// contexts named. kubeconfig, when set, is recorded as the source's
// kubeconfig label so the scanner uses the same file.
func (f *Finder) Kubernetes(ctx context.Context, kubeconfig string, only []string) error {
	all, err := k8sscan.Contexts(ctx, kubeconfig)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, n := range only {
		want[n] = true
	}
	for _, c := range all {
		if len(want) > 0 && !want[c.Name] {
			continue
		}
		delete(want, c.Name)
		s := sources.Source{Type: sources.TypeK8s, Location: "k8s://" + c.Name, FoundBy: "kubeconfig", Labels: map[string]string{}}
		if c.Cluster != "" {
			s.Labels["cluster"] = c.Cluster
		}
		if u, err := url.Parse(c.Server); err == nil && u.Host != "" {
			s.Labels["k8s-server"] = u.Host
		}
		if kubeconfig != "" {
			s.Labels["kubeconfig"] = kubeconfig
		}
		f.Add(s)
	}
	for n := range want {
		f.Skip(fmt.Sprintf("k8s context %q is not in the kubeconfig", n))
	}
	if len(all) == 0 {
		f.Skip("the kubeconfig has no contexts")
	}
	return nil
}
