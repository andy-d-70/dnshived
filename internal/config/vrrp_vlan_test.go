// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import (
	"strings"
	"testing"
)

func vrrpCluster(scopes map[string]ScopeConfig) *Cluster {
	return &Cluster{SchemaVersion: CurrentSchemaVersion, ClusterID: "c", NodeID: "core-1-x", Role: RoleCore1,
		ControlAddr: "192.0.2.1:9443", DataDir: "/tmp", HelperSocket: "/run/x.sock", PSK: "0123456789abcdef0123456789abcdef",
		Platform: &Platform{Mgmt: "ens18", Workers: []string{"ens19", "ens20"}},
		MgmtVIP:  &MgmtVIPConfig{VIP: "192.0.2.254/24", VRRPID: 60}, Scopes: scopes}
}

func vscope(parent string, vlan, vrrp int, net string) ScopeConfig {
	return ScopeConfig{Parent: parent, VLANID: vlan, VRRPID: vrrp, VIP: net + ".254/24", NodeIP: net + ".22/24",
		Gateway: net + ".1", DHCPRange: [2]string{net + ".100", net + ".200"}, PreferredWorker: RoleCore1}
}

func TestValidate_VRRPIDUniquePerVLAN(t *testing.T) {
	ok := vrrpCluster(map[string]ScopeConfig{
		"a": vscope("ens19", 100, 5, "10.0.100"),
		"b": vscope("ens19", 101, 5, "10.0.101"),
	})
	if err := ok.validate(); err != nil {
		t.Errorf("same VRRP ID on two VLANs must be valid: %v", err)
	}
	if got := ok.VRRPReuse(); len(got) != 1 || got[0] != "vrrp_id 5: a, b" {
		t.Errorf("VRRPReuse = %q", got)
	}
	for name, scopes := range map[string]map[string]ScopeConfig{
		"same VLAN on two trunks": {"a": vscope("ens19", 100, 5, "10.0.100"), "b": vscope("ens20", 100, 5, "10.0.101")},
		"two untagged scopes":     {"a": vscope("ens19", 0, 5, "10.0.100"), "b": vscope("ens20", 0, 5, "10.0.101")},
		"management VIP's ID":     {"a": vscope("ens19", 100, 60, "10.0.100")},
	} {
		if err := vrrpCluster(scopes).validate(); err == nil || !strings.Contains(err.Error(), "vrrp_id") {
			t.Errorf("%s: err = %v, want a vrrp_id conflict", name, err)
		}
	}
}
