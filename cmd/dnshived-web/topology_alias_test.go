// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
)

func TestBuildTopologyNode_ShowsEachCoresOwnNames(t *testing.T) {
	c := config.Cluster{
		Platform: &config.Platform{Mgmt: config.MgmtAlias, Workers: []string{"trunk1"},
			WorkerOverrides: map[string]map[string]string{config.RoleCore3: {"trunk1": "eth1"}},
			MgmtOverrides:   map[string]string{config.RoleCore3: "eth0"}},
		Scopes: map[string]config.ScopeConfig{"office": {Parent: "trunk1", VLANID: 104, VIP: "192.168.104.1/24"}},
	}
	tn := buildTopologyNode(NodeConfig{Name: "core-3"}, nodeStatus{Role: config.RoleCore3}, nil, c, nil)
	if tn.MgmtIface != "mgmt" || tn.MgmtLocal != "eth0" {
		t.Errorf("mgmt = %q / %q, want mgmt / eth0", tn.MgmtIface, tn.MgmtLocal)
	}
	if len(tn.Interfaces) != 1 || tn.Interfaces[0].Name != "trunk1" || tn.Interfaces[0].Local != "eth1" {
		t.Fatalf("Interfaces = %+v, want trunk1 with local eth1", tn.Interfaces)
	}
	if got := tn.Interfaces[0].VLANs[0].IfaceName; got != "eth1.104" {
		t.Errorf("IfaceName = %q, want eth1.104 (this core's own interface)", got)
	}
}
