// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/netsnap"
)

func TestSharedNetSnap_OneDumpForManyLookups(t *testing.T) {
	old := takeNetSnap
	t.Cleanup(func() {
		takeNetSnap = old
		netSnapCache.snap = nil
	})
	netSnapCache.snap = nil
	calls := 0
	takeNetSnap = func() (*netsnap.Snapshot, error) { calls++; return netsnap.Take() }
	for range 50 {
		if _, err := sharedNetSnap(); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("50 lookups took %d kernel dumps, want 1", calls)
	}
}

func TestLocalScopeParent_UsesThisCoresName(t *testing.T) {
	old := currentConfig.Load()
	t.Cleanup(func() { currentConfig.Store(old) })
	currentConfig.Store(&config.Cluster{Role: config.RoleCore3, Platform: &config.Platform{Workers: []string{"trunk1"},
		WorkerOverrides: map[string]map[string]string{config.RoleCore3: {"trunk1": "eth1"}}}})
	if got := localScopeParent("trunk1"); got != "eth1" {
		t.Errorf("localScopeParent(trunk1) = %q, want eth1", got)
	}
}
