// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnsrelay/dnsanswer"
)

func TestNamesAboveTableNames(t *testing.T) {
	old := heldAbove.Load()
	t.Cleanup(func() { heldAbove.Store(old) })
	heldAbove.Store(namesAbove(&dnsanswer.Spec{RRs: []dnsanswer.RR{{Owner: "host1.demo.lan"}, {Owner: "h.corp.example.com"}, {Owner: "anna"}}}))
	for name, want := range map[string]bool{"demo.lan": true, "lan": true, "corp.example.com.": true, "example.com": true,
		"host1.demo.lan": false, "x.host1.demo.lan": false, "other.lan": false, "anna": false, "": false} {
		if isHeldAbove(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
}
