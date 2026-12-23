// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalNodeIP_OverrideThenSuffixThenOwnAddress(t *testing.T) {
	sc := ScopeConfig{VIP: "198.51.100.254/24", NodeIPOverrides: map[string]string{RoleCore2: "198.51.100.9/24"}}
	cases := []struct{ role, suffix, addr, want string }{
		{RoleCore2, "11", "192.0.2.11:9443", "198.51.100.9/24"},
		{RoleCore1, "12", "192.0.2.12:9443", "198.51.100.12/24"},
		{RoleCore3, "", "192.0.2.13:9443", "198.51.100.13/24"},
		{RoleCore3, "", "not-an-address", ""},
		{RoleCore3, "300", "192.0.2.13:9443", ""},
	}
	for _, c := range cases {
		if got := LocalNodeIP(sc, c.role, c.suffix, c.addr); got != c.want {
			t.Errorf("LocalNodeIP(%s, suffix %q, %s) = %q, want %q", c.role, c.suffix, c.addr, got, c.want)
		}
	}
	if got := LocalNodeIP(ScopeConfig{VIP: "10.1.2.254/23"}, RoleCore1, "22", ""); got != "10.1.2.22/23" {
		t.Errorf("/23: got %q, want 10.1.2.22/23 (network base, last octet replaced)", got)
	}
}

func TestLoad_FillsOnlyMissingNodeIPsForOwnRole(t *testing.T) {
	c := Cluster{
		SchemaVersion: CurrentSchemaVersion, ClusterID: "c", NodeID: "core-3-x", Role: RoleCore3, ControlAddr: "192.0.2.13:9443",
		DataDir: t.TempDir(), HelperSocket: "/run/x.sock", PSK: "0123456789abcdef0123456789abcdef",
		Platform:      &Platform{Mgmt: "mgmt", Workers: []string{"trunk1"}},
		ScopeDefaults: &ScopeDefaults{NodeIPSuffixes: map[string]string{RoleCore1: "12", RoleCore3: "13"}},
		Scopes: map[string]ScopeConfig{
			"new": {Parent: "trunk1", VLANID: 1100, VIP: "172.18.0.254/24", Gateway: "172.18.0.1", DHCPRange: [2]string{"172.18.0.100", "172.18.0.200"}, VRRPID: 1, PreferredWorker: RoleCore1},
			"old": {Parent: "trunk1", VLANID: 1000, VIP: "172.17.0.254/24", NodeIP: "172.17.0.77/24", Gateway: "172.17.0.1", DHCPRange: [2]string{"172.17.0.100", "172.17.0.200"}, VRRPID: 2, PreferredWorker: RoleCore1},
		},
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cluster.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if ip := got.Scopes["new"].NodeIP; ip != "172.18.0.13/24" {
		t.Errorf("new scope node_ip = %q, want 172.18.0.13/24 (core-3's suffix)", ip)
	}
	if ip := got.Scopes["old"].NodeIP; ip != "172.17.0.77/24" {
		t.Errorf("old scope node_ip = %q, want it unchanged", ip)
	}
}
