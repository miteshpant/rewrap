// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"strings"
	"testing"
)

// TR-26: the middlebox's line names the endpoint behind it.
func TestMiddleboxNoteNamesTheEndpoint(t *testing.T) {
	if got := middleboxNote("tls://127.0.0.1:51253"); !strings.HasPrefix(got, "tls://127.0.0.1:51253 through a middlebox") || strings.Contains(got, "above") {
		t.Fatalf("%q", got)
	}
}
