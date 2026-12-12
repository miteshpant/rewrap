// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Enrollment sets up an installed agent: the server, its sources and its
// token. It backs `rewrap-agent enroll`.
type Enrollment struct {
	ConfigPath   string   // agent config to create or update
	Server       string   // https://rewrap.example.com
	Sources      []string // replace the configured sources when non-empty
	Token        string   // the agent token from the server
	AllowMigrate *bool    // set allow_migrate when non-nil
	InsecureHTTP bool     // allow a plain-HTTP server (testing only)
	Group        string   // group that may read the token and config (default "rewrap" if it exists)
}

// Enroll writes the agent config and token file. The token goes to the
// config's token_file (default: agent-token next to the config), readable
// only by root and the agent's group, never into the config itself.
func Enroll(e Enrollment) (Config, error) {
	var c Config
	if e.ConfigPath == "" {
		return c, errors.New("enroll: config path is required")
	}
	if _, err := os.Stat(e.ConfigPath); err == nil {
		if c, err = LoadConfig(e.ConfigPath); err != nil {
			return c, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	if e.Server != "" {
		c.Server = strings.TrimRight(e.Server, "/")
	}
	if len(e.Sources) > 0 {
		c.Sources = e.Sources
	}
	if e.AllowMigrate != nil {
		c.AllowMigrate = *e.AllowMigrate
	}
	if e.InsecureHTTP {
		c.InsecureHTTP = true
	}
	token := strings.TrimSpace(e.Token)
	if token == "" {
		return c, errors.New("enroll: no token (set REWRAP_AGENT_TOKEN or pipe it on standard input)")
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return c, errors.New("enroll: the token must be one word")
	}
	if c.TokenFile == "" {
		c.TokenFile = filepath.Join(filepath.Dir(e.ConfigPath), "agent-token")
	}
	c.TokenEnv = ""
	// Validate before writing anything: server URL, sources, interval.
	if _, err := newWithToken(c, token, ""); err != nil {
		return c, err
	}

	gid := -1
	group := e.Group
	if group == "" {
		group = "rewrap"
	}
	if runtime.GOOS != "windows" {
		if g, err := user.LookupGroup(group); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
		} else if e.Group != "" {
			return c, fmt.Errorf("enroll: group %s: %w", e.Group, err)
		}
	}
	mode := os.FileMode(0o600)
	if gid >= 0 {
		mode = 0o640
	}
	if err := os.MkdirAll(filepath.Dir(e.ConfigPath), 0o755); err != nil {
		return c, err
	}
	if err := writePrivate(c.TokenFile, []byte(token+"\n"), mode, gid); err != nil {
		return c, err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return c, err
	}
	if err := writePrivate(e.ConfigPath, append(b, '\n'), mode, gid); err != nil {
		return c, err
	}
	return c, nil
}

// writePrivate replaces path atomically with data, mode and group.
func writePrivate(path string, data []byte, mode os.FileMode, gid int) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	if gid >= 0 {
		if err := os.Chown(tmp.Name(), -1, gid); err != nil {
			return fmt.Errorf("enroll: set group of %s: %w", path, err)
		}
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return restrict(path)
}
