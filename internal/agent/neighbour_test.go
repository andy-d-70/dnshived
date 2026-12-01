// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestCheckNeighbourTable(t *testing.T) {
	old := neighbourTableFor
	t.Cleanup(func() { neighbourTableFor = old })
	scopes := map[string]config.ScopeConfig{}
	for _, n := range []string{"a", "b", "c", "d"} {
		scopes[n] = config.ScopeConfig{Parent: "ens19", VLANID: 100 + len(scopes), VRRPID: 1}
	}
	a := New(config.RoleCore1, "test-node", 1, "", t.TempDir(), scopes, nil)

	cases := []struct {
		entries, limit int
		want           bool
	}{
		{100, 1024, false},
		{930, 1024, true},
		{10, 70, true},
	}
	for _, c := range cases {
		neighbourTableFor = func() (int, int, bool) { return c.entries, c.limit, true }
		got := a.checkNeighbourTable()
		if (len(got) == 1) != c.want {
			t.Errorf("entries %d limit %d: findings %v, want report=%v", c.entries, c.limit, got, c.want)
		}
		if len(got) == 1 && (got[0].What != "neighbour_table" || !strings.Contains(got[0].Detail, "gc_thresh3")) {
			t.Errorf("finding = %+v", got[0])
		}
	}
	neighbourTableFor = func() (int, int, bool) { return 0, 0, false }
	if got := a.checkNeighbourTable(); got != nil {
		t.Errorf("unreadable table must not report: %v", got)
	}
}
