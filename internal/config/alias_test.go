// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import "testing"

func TestIsAlias_OnlyTheNeutralNames(t *testing.T) {
	for name, want := range map[string]bool{
		"mgmt": true, "trunk1": true, "trunk2": true, "trunk250": true,
		"trunk0": false, "trunk": false, "trunk01": false, "trunk1000": false,
		"ens19": false, "eth1": false, "mgmt0": false, "": false,
	} {
		if got := IsAlias(name); got != want {
			t.Errorf("IsAlias(%q) = %v, want %v", name, got, want)
		}
	}
	if TrunkAlias(1) != "trunk1" || !IsAlias(TrunkAlias(12)) {
		t.Errorf("TrunkAlias(1) = %q, TrunkAlias(12) = %q", TrunkAlias(1), TrunkAlias(12))
	}
}

func TestResolve_AliasesMapPerRole(t *testing.T) {
	p := &Platform{
		Mgmt: MgmtAlias, Workers: []string{"trunk1"},
		WorkerOverrides: map[string]map[string]string{RoleCore1: {"trunk1": "ens19"}, RoleCore3: {"trunk1": "eth1"}},
		MgmtOverrides:   map[string]string{RoleCore1: "ens18", RoleCore3: "eth0"},
	}
	if got := p.ResolveParent(RoleCore3, "trunk1"); got != "eth1" {
		t.Errorf("ResolveParent(core-3, trunk1) = %q, want eth1", got)
	}
	if got := p.ResolveMgmt(RoleCore1); got != "ens18" {
		t.Errorf("ResolveMgmt(core-1) = %q, want ens18", got)
	}
	if got := p.ResolveParent(RoleCore2, "trunk1"); got != "trunk1" {
		t.Errorf("ResolveParent(core-2 without mapping, trunk1) = %q, want trunk1 (reported as missing by the agent)", got)
	}
}
