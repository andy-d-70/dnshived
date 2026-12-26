// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"
	"time"

	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/identity"
)

func TestDualAddress(t *testing.T) {
	tests := []struct {
		name      string
		state     string
		serving   bool
		reachable bool
		peerHas   []string
		want      bool
	}{
		{"both hold it", "MASTER", false, true, []string{"office"}, true},
		{"this core is backup", "BACKUP", false, true, []string{"office"}, false},
		{"this core serves", "MASTER", true, true, []string{"office"}, false},
		{"nobody else serves", "MASTER", false, true, nil, false},
		{"the peer is gone, its list is old", "MASTER", false, false, []string{"office"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := cluster.NewObserver(identity.Identity{ClusterID: "c", NodeID: "n", Role: config.RoleCore1}, "192.0.2.1:9443", nil, "psk")
			o.SetPeerForTest("192.0.2.2:9443", &cluster.PeerState{Addr: "192.0.2.2:9443", Reachable: tt.reachable,
				Identity: &identity.Identity{Role: config.RoleCore2, Serving: tt.peerHas}})
			a := New(config.RoleCore1, "n", 1, "psk", t.TempDir(), nil, o)
			a.serving["office"] = tt.serving
			start := time.Now()
			if _, ok := a.dualAddress("office", tt.state, start); ok {
				t.Fatal("reported at once: a handover overlaps for a moment")
			}
			if _, ok := a.dualAddress("office", tt.state, start.Add(dualAddressAfter)); ok != tt.want {
				t.Fatalf("reported = %v, want %v", ok, tt.want)
			}
		})
	}
}
