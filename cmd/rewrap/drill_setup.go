//go:build !rewrap_finder && !rewrap_agentwatch

package main

// Loading a drill's inputs: shared by drill (rewrap, rewrap-scanner) and
// rehearsal (rewrap, rewrap-remediator).

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/miteshpant/rewrap/pkg/agility"
	"github.com/miteshpant/rewrap/pkg/plan"
	"github.com/miteshpant/rewrap/pkg/scan"
)

type drillFlags struct {
	scenario, cfgPath, settingsPath *string
	params                          multiFlag
}

func addDrillFlags(fs *flag.FlagSet) *drillFlags {
	d := &drillFlags{
		scenario:     fs.String("scenario", "quantum", "built-in scenario ID (see rewrap drill --list) or a scenario file (JSON)"),
		cfgPath:      fs.String("config", "", "planning file: systems, owners, target dates, exceptions and vendors (JSON)"),
		settingsPath: fs.String("settings", "", "drill settings: effort per path, overrides, score window (JSON)"),
	}
	fs.Var(&d.params, "param", "scenario parameter as name=value (repeatable), e.g. --param issuer=\"Example CA\"")
	return d
}

type drillInputs struct {
	scenario agility.Scenario
	params   map[string]string
	cfg      *plan.Config
	settings agility.Settings
	results  []*scan.Result
}

func (d *drillFlags) load(scans []string) (*drillInputs, error) {
	in := &drillInputs{cfg: &plan.Config{}}
	sc, ok := agility.Builtin(*d.scenario)
	if !ok {
		b, err := os.ReadFile(*d.scenario)
		if err != nil {
			return nil, exitError{exitUsage, fmt.Sprintf("%q is neither a built-in scenario (see rewrap drill --list) nor a readable file", *d.scenario)}
		}
		if sc, err = agility.ParseScenario(b); err != nil {
			return nil, fmt.Errorf("%s: %w", *d.scenario, err)
		}
	}
	in.scenario = sc
	pm := map[string]string{}
	for _, p := range d.params {
		k, v, ok := strings.Cut(p, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, exitError{exitUsage, fmt.Sprintf("--param %q: use name=value", p)}
		}
		pm[strings.TrimSpace(k)] = v
	}
	if len(pm) > 0 {
		in.params = pm
	}
	if *d.cfgPath != "" {
		b, err := os.ReadFile(*d.cfgPath)
		if err != nil {
			return nil, err
		}
		if in.cfg, err = plan.ParseConfig(b); err != nil {
			return nil, fmt.Errorf("%s: %w", *d.cfgPath, err)
		}
	}
	if *d.settingsPath != "" {
		b, err := os.ReadFile(*d.settingsPath)
		if err != nil {
			return nil, err
		}
		if in.settings, err = agility.ParseSettings(b); err != nil {
			return nil, fmt.Errorf("%s: %w", *d.settingsPath, err)
		}
	}
	for _, path := range scans {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var res scan.Result
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, fmt.Errorf("%s is not a rewrap JSON scan: %w", path, err)
		}
		in.results = append(in.results, &res)
	}
	return in, nil
}
