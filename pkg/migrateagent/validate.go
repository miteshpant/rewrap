// SPDX-License-Identifier: FSL-1.1-ALv2

package migrateagent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/miteshpant/rewrap/pkg/scan"
)

// validators are each platform's own syntax check, run on a copy of the
// file. {file} is the copy's path.
var validators = map[string][]string{
	"nginx":   {"nginx", "-t", "-q", "-c", "{file}"},
	"haproxy": {"haproxy", "-c", "-q", "-f", "{file}"},
	"apache":  {"apachectl", "-t", "-f", "{file}"},
	"caddy":   {"caddy", "validate", "--adapter", "caddyfile", "--config", "{file}"},
	"envoy":   {"envoy", "--mode", "validate", "-c", "{file}"},
	"openssh": {"sshd", "-t", "-f", "{file}"},
}

// validate runs the platform's validator on the file before and after
// the change, when it is installed. The change fails only if the original
// passes and the change does not: a configuration that already fails
// alone (includes, certificates, keys not on this machine) proves nothing.
func validate(ctx context.Context, t Task, before, after []byte, add func(string, error, string), skip func(string, string)) {
	platform := ""
	for _, s := range scan.KexSettings(t.Path, after) {
		platform = s.Platform
		break
	}
	if platform == "ingress-nginx" {
		skip("validator", "an ingress-nginx ConfigMap is checked by the controller when it loads it")
		return
	}
	argv, ok := validators[platform]
	if !ok {
		return
	}
	bin, err := exec.LookPath(argv[0])
	if err != nil {
		skip("validator", argv[0]+" is not installed here: the configuration's syntax was not checked by "+platform+" itself")
		return
	}
	run := func(content []byte) (string, error) {
		dir, err := os.MkdirTemp("", "rewrap-validate-")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(dir)
		f := filepath.Join(dir, path.Base(t.Path))
		if err := os.WriteFile(f, content, 0o600); err != nil {
			return "", err
		}
		args := make([]string, 0, len(argv)-1)
		for _, a := range argv[1:] {
			args = append(args, strings.ReplaceAll(a, "{file}", f))
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, bin, args...)
		cmd.Dir, cmd.Env = dir, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if _, err := run(before); err != nil {
		skip("validator", fmt.Sprintf("%s rejects the original file alone too (it may include files or keys not here), so it cannot judge the change", argv[0]))
		return
	}
	if out, err := run(after); err != nil {
		add("validator", fmt.Errorf("%s accepts the original but rejects the change: %s", argv[0], firstLines(out, 4)), "")
		return
	}
	add("validator", nil, argv[0]+" accepts the changed file")
}
