// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"

	"dnshived/internal/config"
)

func TestPoolPart_CoresNeverShareAPart(t *testing.T) {
	cases := []struct {
		suffixes map[string]string
		cores    []string
		parts    int
	}{
		{map[string]string{"core-1": "1", "core-2": "2", "core-3": "3"}, []string{"core-1", "core-2", "core-3"}, 3},
		{map[string]string{"core-1": "1", "core-3": "3"}, []string{"core-1", "core-3"}, 2},
		{nil, []string{"core-1", "core-3"}, 3},
		{map[string]string{"core-1": "1", "core-2": "2", "core-3": "3"}, []string{"core-2", "core-3"}, 3},
	}
	for _, c := range cases {
		seen := map[int]bool{}
		for _, role := range c.cores {
			part, parts, ok := poolPart(role, c.suffixes, len(c.cores))
			if !ok || parts != c.parts || part < 0 || part >= parts || seen[part] {
				t.Fatalf("%v %v: %s got part %d of %d (ok %v)", c.suffixes, c.cores, role, part, parts, ok)
			}
			seen[part] = true
		}
	}
}

func TestRelayOptions_WithoutALeaderTheCoreServesItsPart(t *testing.T) {
	a := New(config.RoleCore2, "n", 1, "psk", t.TempDir(), nil, nil)
	cluster := config.Cluster{Peers: []string{"a", "b"}}
	if o := a.relayOptions(cluster); o.LeaseSync {
		t.Fatalf("no lease store: %+v", o)
	}
	a.SetLeaseStoreOn()
	if o := a.relayOptions(cluster); !o.LeaseSync || o.Parts != 3 || o.Part != 1 {
		t.Fatalf("store without leader: %+v", o)
	}
	a.SetLeaseSync(true)
	if o := a.relayOptions(cluster); !o.LeaseSync || o.Parts != 0 {
		t.Fatalf("replicating: %+v", o)
	}
}
