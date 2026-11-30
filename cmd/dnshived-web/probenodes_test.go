// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "testing"

func TestProbeNodesDiffer(t *testing.T) {
	c1 := probeClusterNodePatch{Name: "core-1", Addr: "10.0.0.52:9443", TLS: true}
	c2 := probeClusterNodePatch{Name: "core-2", Addr: "10.0.0.51:9443", TLS: true}
	want := []probeClusterNodePatch{c1, c2}
	tests := []struct {
		name string
		have []probeClusterNodePatch
		diff bool
	}{
		{"same", []probeClusterNodePatch{c2, c1}, false},
		{"extra entry only", []probeClusterNodePatch{c1, c2, {Name: "core-3", Addr: "x:1"}}, false},
		{"core missing", []probeClusterNodePatch{c1}, true},
		{"old address", []probeClusterNodePatch{{Name: "core-1", Addr: "10.0.0.55:9443", TLS: true}, c2}, true},
		{"tls differs", []probeClusterNodePatch{{Name: "core-1", Addr: c1.Addr}, c2}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := probeNodesDiffer(tt.have, want); (got != "") != tt.diff {
				t.Fatalf("probeNodesDiffer = %q, want differ=%v", got, tt.diff)
			}
		})
	}
}
