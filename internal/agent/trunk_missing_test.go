// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestCheckTrunkLinkState_ReportsAnAliasWithoutInterface(t *testing.T) {
	scopes := map[string]config.ScopeConfig{"office": {Parent: "trunk1", VLANID: 104}}
	a := New(config.RoleCore2, "test-node", 1, "", t.TempDir(), scopes, nil)
	a.SetPlatform(&config.Platform{Mgmt: config.MgmtAlias, Workers: []string{"trunk1"},
		WorkerOverrides: map[string]map[string]string{config.RoleCore2: {"trunk1": "definitely-missing-xyz"}}})

	found := a.checkTrunkLinkState()
	if len(found) != 1 || found[0].What != "trunk_missing" || found[0].Scope != "trunk1" {
		t.Fatalf("found = %+v, want one trunk_missing for trunk1", found)
	}
	if !strings.Contains(found[0].Detail, "trunk1 is definitely-missing-xyz on this core") {
		t.Errorf("Detail = %q", found[0].Detail)
	}
	if a.isTrunkLinkDown("trunk1") {
		t.Error("a missing interface must not count as a link that went down")
	}
}

func TestMissingTrunkDetail_NoMapping(t *testing.T) {
	if got := missingTrunkDetail("trunk2", "trunk2"); !strings.Contains(got, "no mapping") {
		t.Errorf("detail = %q, want it to name the missing mapping", got)
	}
}
