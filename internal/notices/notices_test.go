package notices

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite THIRD_PARTY_NOTICES.md")

// The notices shipped with every binary and image must list every
// third-party module compiled into any of them, with its license text.
func TestNoticesUpToDate(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	root, _ := filepath.Abs("../..")
	got, err := Generate(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "THIRD_PARTY_NOTICES.md")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run: go test ./internal/notices -update)", err)
	}
	if string(got) != string(want) {
		t.Fatal("THIRD_PARTY_NOTICES.md is out of date; run: go test ./internal/notices -update")
	}
	for _, m := range []string{"filippo.io/age", "github.com/cloudflare/circl", "modernc.org/sqlite", "github.com/aws/smithy-go"} {
		if !strings.Contains(string(got), "`"+m+"`") {
			t.Errorf("%s missing", m)
		}
	}
}

func TestClassify(t *testing.T) {
	for text, want := range map[string]string{
		"Apache License\nVersion 2.0, January 2004":                              "Apache-2.0",
		"Permission is hereby granted, free of charge, to any person":            "MIT",
		"Redistribution and use in source and binary forms ... Neither the name": "BSD-3-Clause",
		"Redistribution and use in source and binary forms, with or without":     "BSD-2-Clause",
		"Mozilla Public License Version 2.0":                                     "MPL-2.0",
		"Permission to use, copy, modify, and/or distribute this software":       "ISC",
		"has been dedicated to the public\ndomain by the authors":                "Public-Domain",
		"GNU AFFERO GENERAL PUBLIC LICENSE":                                      "",
		"something else":                                                         "",
	} {
		if got := classify(text); got != want {
			t.Errorf("classify(%.30q) = %q, want %q", text, got, want)
		}
	}
}
