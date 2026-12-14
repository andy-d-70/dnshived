// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"
)

func TestForeignDHCPWarningsOncePerServerAndScope(t *testing.T) {
	seen := []nodeForeignDHCP{{Scope: "lan", Server: "192.0.2.2", AgeSecs: 5}}
	got := foreignDHCPWarnings([]statusRow{
		{Status: nodeStatus{ForeignDHCP: seen}},
		{Status: nodeStatus{ForeignDHCP: seen}},
		{},
	})
	if len(got) != 1 || !strings.HasPrefix(got[0], "ROGUE DHCP: server 192.0.2.2") {
		t.Fatalf("got %q", got)
	}
	if coherenceWarningTitle(got[0]) == "" {
		t.Error("the warning needs an explanation")
	}
}
