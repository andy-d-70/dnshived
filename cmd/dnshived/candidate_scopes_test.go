// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"testing"

	"dnshived/internal/config"
)

func TestMissingScopes(t *testing.T) {
	with := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {}}}
	tests := []struct {
		name string
		live *config.Cluster
		upd  configUpdate
		want bool
	}{
		{"left out", with, configUpdate{}, true},
		{"last scope removed", with, configUpdate{Scopes: map[string]config.ScopeConfig{}}, false},
		{"own fields only", with, configUpdate{OwnOnly: true}, false},
		{"cluster without scopes", &config.Cluster{}, configUpdate{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := missingScopes(tt.live, tt.upd); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStagingWithoutScopesIsRefused(t *testing.T) {
	path := writeBaseConfig(t)
	seed := configUpdate{PSK: testPSK, Platform: testPlatform(), Scopes: map[string]config.ScopeConfig{"office": {
		Parent: "ens19", VLANID: 100, VIP: "192.168.100.1/24", DHCPRange: [2]string{"192.168.100.100", "192.168.100.200"},
		Gateway: "192.168.100.1", VRRPID: 51, PreferredWorker: config.RoleCore1,
	}}}
	if status, body := applyConfigUpdate(path, seed, nil, nil, nil); status != http.StatusOK {
		t.Fatalf("seed a scope: %d %v", status, body)
	}
	live, err := config.Load(path)
	if err != nil || len(live.Scopes) != 1 {
		t.Fatalf("seeded configuration: %v", err)
	}
	for _, journal := range []bool{false, true} {
		name := "without journal"
		dir := t.TempDir()
		if journal {
			name = "with journal"
			dir = singleCoreJournal(t, path).dataDir
		}
		t.Run(name, func(t *testing.T) {
			upd := updFrom(*live, "ann")
			upd.Scopes = nil
			status, body := applyCandidateUpdate(dir, path, upd)
			m, _ := body.(map[string]string)
			if status != http.StatusBadRequest || m["error"] != noScopesField {
				t.Fatalf("got %d %v", status, body)
			}
		})
	}
}
