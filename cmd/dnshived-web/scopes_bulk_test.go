// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/configimport"
)

func bulkScopeSet() map[string]config.ScopeConfig {
	return map[string]config.ScopeConfig{
		"a": {VLANID: 1, PreferredWorker: "core-1"},
		"b": {VLANID: 2, DNSMasqDisabled: true, ProbeDisabled: true},
		"c": {VLANID: 3},
	}
}

func TestBulkScopes(t *testing.T) {
	t.Parallel()
	cores := []string{"core-1", "core-2"}
	for _, tc := range []struct {
		action           string
		names            []string
		changed, skipped int
		check            func(map[string]config.ScopeConfig) bool
	}{
		{"disable", []string{"a", "b", "gone"}, 1, 2, func(m map[string]config.ScopeConfig) bool { return m["a"].DNSMasqDisabled && m["a"].ProbeDisabled }},
		{"enable", []string{"b", "b"}, 1, 0, func(m map[string]config.ScopeConfig) bool { return !m["b"].DNSMasqDisabled && !m["b"].ProbeDisabled }},
		{"rebalance", []string{"a", "c"}, 1, 1, func(m map[string]config.ScopeConfig) bool { return m["a"].RebalanceApprovedAt == 7 }},
		{"move:core-2", []string{"a", "c"}, 2, 0, func(m map[string]config.ScopeConfig) bool { return m["c"].PreferredWorker == "core-2" }},
		{"delete", []string{"a", "c"}, 2, 0, func(m map[string]config.ScopeConfig) bool { return len(m) == 1 }},
	} {
		t.Run(tc.action, func(t *testing.T) {
			in := bulkScopeSet()
			out, changed, skipped, err := bulkScopes(in, tc.names, tc.action, cores, 7)
			if err != nil || len(changed) != tc.changed || len(skipped) != tc.skipped || !tc.check(out) {
				t.Fatalf("changed %v skipped %v err %v out %+v", changed, skipped, err, out)
			}
			if len(in) != 3 || in["a"].DNSMasqDisabled || !in["b"].DNSMasqDisabled || in["c"].PreferredWorker != "" {
				t.Errorf("the input was modified: %+v", in)
			}
		})
	}
	for _, action := range []string{"", "drop", "move:core-3", "move:probe"} {
		if _, _, _, err := bulkScopes(bulkScopeSet(), []string{"a"}, action, cores, 7); err == nil {
			t.Errorf("action %q must be refused", action)
		}
	}
}

func TestDeletedScopesFile_ReimportsExactlyTheDeletedScopes(t *testing.T) {
	t.Parallel()
	c := config.Cluster{SchemaVersion: config.CurrentSchemaVersion, ClusterID: "cl-1", PSK: "secret", Scopes: bulkScopeSet()}
	blob, err := deletedScopesFile(c, []string{"a", "c"}, "Test-Passw0rd!x")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "vlan") {
		t.Error("the file is not encrypted")
	}
	src, err := configimport.ParseBackup(blob, "Test-Passw0rd!x")
	if err != nil {
		t.Fatal(err)
	}
	if len(src.Cluster.Scopes) != 2 || src.Cluster.Scopes["a"].VLANID != 1 || src.Cluster.ClusterID != "cl-1" || src.Cluster.PSK != "" {
		t.Errorf("re-read %+v", src.Cluster)
	}
}

func TestBulkResultStore_OnlyItsOwnerReadsIt(t *testing.T) {
	t.Parallel()
	s := &bulkResultStore{items: map[string]bulkResult{}}
	id, err := s.put(bulkResult{user: "anna", File: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.get(id, "ben"); ok {
		t.Error("another user read the file")
	}
	if _, ok := s.get(id, "anna"); !ok {
		t.Error("the owner cannot read it")
	}
	for range bulkResultMax + 5 {
		if _, err := s.put(bulkResult{user: "anna"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.items) > bulkResultMax {
		t.Errorf("%d results kept", len(s.items))
	}
}
