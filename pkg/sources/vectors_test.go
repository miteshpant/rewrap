package sources

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The published test vectors (spec/vectors/sources-v1.json): the reference
// reader accepts every valid document with its number of sources, and
// rejects every invalid one, for the reason given (review D12).
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../spec/vectors/sources-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Valid []struct {
			Name     string `json:"name"`
			Document string `json:"document"`
			Sources  int    `json:"sources"`
		} `json:"valid"`
		Invalid []struct {
			Name     string `json:"name"`
			Document string `json:"document"`
			Reason   string `json:"reason"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Valid) == 0 || len(v.Invalid) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Valid {
		l, err := Read(strings.NewReader(c.Document))
		if err != nil {
			t.Errorf("valid %q rejected: %v", c.Name, err)
			continue
		}
		if len(l.Sources) != c.Sources {
			t.Errorf("valid %q: %d sources, want %d", c.Name, len(l.Sources), c.Sources)
		}
	}
	for _, c := range v.Invalid {
		_, err := Read(strings.NewReader(c.Document))
		if err == nil {
			t.Errorf("invalid %q accepted", c.Name)
			continue
		}
		if c.Reason != "" && !strings.Contains(strings.ToLower(err.Error()), c.Reason) {
			t.Errorf("invalid %q: error %q does not mention %q", c.Name, err, c.Reason)
		}
	}
}
