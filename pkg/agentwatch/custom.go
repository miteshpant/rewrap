// SPDX-License-Identifier: FSL-1.1-ALv2

package agentwatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// A families file adds agents agentwatch does not know: an in-house agent,
// or a new tool before a Rewrap release recognizes it.
//
//	{"families": [
//	  {"id": "custom-acme-assist", "name": "Acme Assist", "vendor": "Acme (internal)",
//	   "executables": ["acme-assist"],
//	   "command_markers": ["acme_assist/main.py"],
//	   "configs": [{"path": "~/.acme-assist/config.json", "mcp": true},
//	               {"path": "{appdata}/AcmeAssist"}]}]}
//
// An agent is installed when one of its configs exists in a user's home,
// and running when a process's executable is one of its executables or its
// command line contains one of its markers. "~" is the user's home and
// "{appdata}" the per-user settings folder (Application Support on macOS,
// AppData\Roaming on Windows, ~/.config on Linux). A config with "mcp":
// true is read for an "mcpServers" object, like Claude Desktop's.
type FamilyFile struct {
	Families []CustomFamily `json:"families"`
}

// CustomFamily is one agent family from a families file.
type CustomFamily struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Vendor         string         `json:"vendor,omitempty"`
	Executables    []string       `json:"executables,omitempty"`
	CommandMarkers []string       `json:"command_markers,omitempty"`
	Configs        []CustomConfig `json:"configs,omitempty"`
}

// CustomConfig is a file or folder that shows a custom agent is installed.
type CustomConfig struct {
	Path string `json:"path"`
	MCP  bool   `json:"mcp,omitempty"`
}

// CustomPrefix starts every custom family's id, so a policy can name a
// custom family and a typo in a built-in one is still refused.
const CustomPrefix = "custom-"

var customID = regexp.MustCompile(`^custom-[a-z0-9][a-z0-9-]{0,62}$`)

// LoadFamilies reads a families file.
func LoadFamilies(path string) ([]Family, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fs, err := ParseFamilies(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return fs, nil
}

// ParseFamilies reads and checks a families file. Unknown fields are
// refused, so a typo does not silently drop a rule.
func ParseFamilies(b []byte) ([]Family, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var ff FamilyFile
	if err := dec.Decode(&ff); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Family
	for i, c := range ff.Families {
		where := fmt.Sprintf("families[%d] (%s)", i, c.ID)
		switch {
		case !customID.MatchString(c.ID):
			return nil, fmt.Errorf("%s: id must start with %q and use lower-case letters, digits and dashes", where, CustomPrefix)
		case seen[c.ID]:
			return nil, fmt.Errorf("%s: duplicate id", where)
		case strings.TrimSpace(c.Name) == "":
			return nil, fmt.Errorf("%s: name is required", where)
		case len(c.Executables)+len(c.CommandMarkers)+len(c.Configs) == 0:
			return nil, fmt.Errorf("%s: give at least one executable, command marker or config", where)
		}
		seen[c.ID] = true
		for _, e := range c.Executables {
			if e == "" || strings.ContainsAny(e, `/\ `) {
				return nil, fmt.Errorf("%s: executable %q must be a bare program name, like \"acme-assist\"", where, e)
			}
		}
		for _, m := range c.CommandMarkers {
			// A short marker would match unrelated processes.
			if len(m) < 6 {
				return nil, fmt.Errorf("%s: command marker %q is too short to identify the agent (6 characters at least)", where, m)
			}
		}
		for _, cf := range c.Configs {
			if !strings.HasPrefix(cf.Path, "~/") && !strings.HasPrefix(cf.Path, "{appdata}/") {
				return nil, fmt.Errorf("%s: config path %q must start with ~/ or {appdata}/ (it is read in each user's home)", where, cf.Path)
			}
			if strings.Contains(cf.Path, "..") {
				return nil, fmt.Errorf("%s: config path %q must not contain ..", where, cf.Path)
			}
		}
		out = append(out, c.family())
	}
	return out, nil
}

func (c CustomFamily) family() Family {
	vendor := c.Vendor
	if vendor == "" {
		vendor = "custom"
	}
	exes := make([]string, len(c.Executables))
	for i, e := range c.Executables {
		exes[i] = strings.ToLower(strings.TrimSuffix(e, ".exe"))
	}
	configs := append([]CustomConfig(nil), c.Configs...)
	return Family{ID: c.ID, Name: c.Name, Vendor: vendor, Custom: true, exes: exes, args: append([]string(nil), c.CommandMarkers...),
		configs: func(goos, home string) []configSpec {
			var specs []configSpec
			for _, cf := range configs {
				p := cf.Path
				if rest, ok := strings.CutPrefix(p, "{appdata}/"); ok {
					p = filepath.Join(appSupport(goos, home), filepath.FromSlash(rest))
				} else {
					p = filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(p, "~/")))
				}
				kind := kindPresence
				if cf.MCP {
					kind = kindMCPServers
				}
				specs = append(specs, configSpec{path: p, kind: kind})
			}
			return specs
		}}
}

// knownFamily reports whether id names a built-in family or could name a
// custom one (a policy is read before the families file it applies to).
func knownFamily(id string) bool {
	if _, ok := FamilyByID(id); ok {
		return true
	}
	return customID.MatchString(id)
}
