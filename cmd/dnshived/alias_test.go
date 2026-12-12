// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"reflect"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func aliasCluster() *config.Cluster {
	return &config.Cluster{Role: config.RoleCore1, Platform: &config.Platform{
		Mgmt: config.MgmtAlias, Workers: []string{"trunk1", "trunk2"},
		WorkerOverrides: map[string]map[string]string{config.RoleCore1: {"trunk1": "ens19", "trunk2": "ens20"}},
		MgmtOverrides:   map[string]string{config.RoleCore1: "ens18"},
	}}
}

func TestProbeInterfaceMap_AliasesOnly(t *testing.T) {
	got := probeInterfaceMap(aliasCluster().Platform, config.RoleCore1)
	want := map[string]string{"trunk1": "ens19", "trunk2": "ens20", "mgmt": "ens18"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("probeInterfaceMap = %v, want %v", got, want)
	}
	old := &config.Platform{Mgmt: "ens18", Workers: []string{"ens19"},
		WorkerOverrides: map[string]map[string]string{config.RoleCore3: {"ens19": "eth1"}}}
	if got := probeInterfaceMap(old, config.RoleCore3); got != nil {
		t.Errorf("probeInterfaceMap(existing cluster names) = %v, want nil (probe config unchanged)", got)
	}
}

func TestProbeLocals_ResolveThroughMap(t *testing.T) {
	m := map[string]string{"trunk1": "ens19"}
	if got := probeLocals(m, []string{"trunk1", "ens20"}); !reflect.DeepEqual(got, []string{"ens19", "ens20"}) {
		t.Errorf("probeLocals = %v", got)
	}
	if probeLocal(nil, "ens19") != "ens19" {
		t.Error("probeLocal without a map must keep the name")
	}
}

func TestCandidateRoleInterfaces_UnheardAliasTakesThisCoresName(t *testing.T) {
	cfg := aliasCluster()
	trunks := []string{"ens19", "ens20"}
	canonicalOf := map[string]string{"ens19": "trunk1", "ens20": "trunk2"}
	ri, warnings := candidateRoleInterfaces(cfg, trunks, canonicalOf, map[string]string{"ens19": "eth1", "ens20": ""}, "")
	if !reflect.DeepEqual(ri.Workers, map[string]string{"trunk1": "eth1", "trunk2": "ens20"}) {
		t.Errorf("Workers = %v, want trunk1->eth1 (heard), trunk2->ens20 (this core's name)", ri.Workers)
	}
	if ri.Mgmt != "ens18" {
		t.Errorf("Mgmt = %q, want ens18 (this core's name when the candidate reported none)", ri.Mgmt)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "trunk2") || !strings.Contains(warnings[0], "assuming ens20") {
		t.Errorf("warnings = %q, want one naming trunk2 and the assumed name", warnings)
	}
}

func TestCandidateRoleInterfaces_ExistingNamesUnchanged(t *testing.T) {
	cfg := &config.Cluster{Role: config.RoleCore1, Platform: &config.Platform{Mgmt: "ens18", Workers: []string{"ens19"}}}
	ri, warnings := candidateRoleInterfaces(cfg, []string{"ens19"}, map[string]string{"ens19": "ens19"}, map[string]string{"ens19": ""}, "")
	if len(ri.Workers) != 0 || ri.Mgmt != "" {
		t.Errorf("ri = %+v, want nothing for a cluster without aliases", ri)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "keeping the name ens19") {
		t.Errorf("warnings = %q", warnings)
	}
}

func TestAliasPlatform_FounderAndUncorrelatedCoresUseFounderNames(t *testing.T) {
	cores := []clusterNode{
		{Role: config.RoleCore1, Self: true},
		{Role: config.RoleCore3, Mgmt: "eth0", WorkerOverride: map[string]string{"ens19": "eth1"}},
	}
	p := aliasPlatform("ens18", []string{"ens19", "ens20"}, cores)
	if p.ResolveParent(config.RoleCore3, "trunk1") != "eth1" || p.ResolveParent(config.RoleCore3, "trunk2") != "ens20" {
		t.Errorf("core-3 mapping = %v", p.WorkerOverrides[config.RoleCore3])
	}
	if p.ResolveMgmt(config.RoleCore1) != "ens18" || p.ResolveMgmt(config.RoleCore3) != "eth0" {
		t.Errorf("MgmtOverrides = %v", p.MgmtOverrides)
	}
	if founderRole(cores) != config.RoleCore1 {
		t.Errorf("founderRole = %q", founderRole(cores))
	}
}
