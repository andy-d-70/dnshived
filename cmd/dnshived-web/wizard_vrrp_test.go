// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"testing"

	"dnshived/internal/config"
)

func TestWizardVRRPIDs_FreeFirstThenReusableOnTheVLAN(t *testing.T) {
	c := config.Cluster{MgmtVIP: &config.MgmtVIPConfig{VRRPID: 60}, Scopes: map[string]config.ScopeConfig{}}
	for id := 1; id <= 255; id++ {
		if id != 60 && id != 7 {
			c.Scopes[string(rune('a'+id%26))+string(rune('a'+id/26))] = config.ScopeConfig{VLANID: 1000 + id, VRRPID: id}
		}
	}
	got := wizardVRRPIDs(c, "1001")
	if len(got) == 0 || got[0] != "7" {
		t.Fatalf("first option = %v, want 7 (free in the whole cluster)", got)
	}
	if slices.Contains(got, "1") || slices.Contains(got, "60") {
		t.Errorf("options must leave out 1 (used on VLAN 1001) and 60 (management): %v", got)
	}
	if !slices.Contains(got, "2") {
		t.Errorf("2 is used only on VLAN 1002 and must be offered for VLAN 1001: %v", got[:5])
	}
}
