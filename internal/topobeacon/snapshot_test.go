// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package topobeacon

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func filledMonitor(scopes int) *ScopeMonitor {
	m := NewScopeMonitor(nil)
	for i := range scopes {
		for _, role := range []string{"core-3", "core-2"} {
			s := &ScopeStatus{Scope: fmt.Sprintf("scope-%04d", i), PeerRole: role, VLANID: i}
			m.entries[scopeKey(s.Scope, role)] = s
		}
	}
	return m
}

func TestSnapshotIsSortedAndACopy(t *testing.T) {
	m := filledMonitor(300)
	got := m.Snapshot()
	if len(got) != 600 || !slices.IsSortedFunc(got, func(a, b ScopeStatus) int {
		return cmp.Or(strings.Compare(a.Scope, b.Scope), strings.Compare(a.PeerRole, b.PeerRole))
	}) {
		t.Fatalf("len %d, not sorted by scope and role", len(got))
	}
	if got[0].Scope != "scope-0000" || got[0].PeerRole != "core-2" || got[1].PeerRole != "core-3" {
		t.Errorf("first entries: %+v %+v", got[0], got[1])
	}
	got[0].Reachable = true
	if m.Snapshot()[0].Reachable {
		t.Error("the answer must be a copy of the entries")
	}
}

func BenchmarkSnapshot(b *testing.B) {
	for _, scopes := range []int{200, 866} {
		m := filledMonitor(scopes)
		b.Run(fmt.Sprint(scopes), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				m.Snapshot()
			}
		})
	}
}
