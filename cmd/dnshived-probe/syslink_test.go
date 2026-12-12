// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"testing"
)

func TestSysLink_MatchesTheKernelAndRefusesPathTricks(t *testing.T) {
	want, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no loopback interface")
	}
	got, err := sysLink("lo")
	if err != nil || got.Index != want.Index || got.Name != "lo" {
		t.Fatalf("sysLink(lo) = %+v, %v; want index %d", got, err, want.Index)
	}
	for _, name := range []string{"", ".", "..", "../lo", "a/b", "definitely-missing-xyz"} {
		if _, err := sysLink(name); err == nil {
			t.Errorf("sysLink(%q) succeeded", name)
		}
	}
}
