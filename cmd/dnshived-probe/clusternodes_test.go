// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"testing"
)

func TestMergeClusterNodes(t *testing.T) {
	c1old := ClusterNode{Name: "core-1", Addr: "10.0.0.55:9443", TLS: true}
	c1 := ClusterNode{Name: "core-1", Addr: "10.0.0.52:9443", TLS: true}
	c2 := ClusterNode{Name: "core-2", Addr: "10.0.0.51:9443", TLS: true}
	c3 := ClusterNode{Name: "core-3", Addr: "10.0.0.26:9443", TLS: true}
	c3other := ClusterNode{Name: "core-3", Addr: "10.0.0.99:9443", TLS: true}
	tests := []struct {
		name    string
		have    []ClusterNode
		reports []nodeReport
		want    []ClusterNode
		changed bool
	}{
		{"no reports", []ClusterNode{c1old}, nil, []ClusterNode{c1old}, false},
		{"own entry replaces old address and peers are added", []ClusterNode{c1old},
			[]nodeReport{{Role: "core-1", Nodes: []ClusterNode{c1, c2, c3}}}, []ClusterNode{c1, c2, c3}, true},
		{"already current", []ClusterNode{c1, c2, c3},
			[]nodeReport{{Role: "core-2", Nodes: []ClusterNode{c2, c1}}}, []ClusterNode{c1, c2, c3}, false},
		{"a core that is down is kept", []ClusterNode{c1, c2, c3},
			[]nodeReport{{Role: "core-1", Nodes: []ClusterNode{c1}}}, []ClusterNode{c1, c2, c3}, false},
		{"own entry beats a peer entry", []ClusterNode{c1},
			[]nodeReport{{Role: "core-1", Nodes: []ClusterNode{c1, c3other}}, {Role: "core-3", Nodes: []ClusterNode{c3}}}, []ClusterNode{c1, c3}, true},
		{"disagreeing peer entries are not taken", []ClusterNode{c1},
			[]nodeReport{{Role: "core-1", Nodes: []ClusterNode{c1, c3other}}, {Role: "core-2", Nodes: []ClusterNode{c2, c3}}}, []ClusterNode{c1, c2}, true},
		{"non-core names are ignored", []ClusterNode{c1},
			[]nodeReport{{Role: "core-1", Nodes: []ClusterNode{c1, {Name: "probe", Addr: "10.0.0.54:9444"}}}}, []ClusterNode{c1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changed := mergeClusterNodes(tt.have, tt.reports)
			if changed != tt.changed || !slices.Equal(got, tt.want) {
				t.Fatalf("got %v changed=%v, want %v changed=%v", got, changed, tt.want, tt.changed)
			}
		})
	}
}

func TestRememberNodeReport_IgnoresNonCoresAndEmpty(t *testing.T) {
	takeNodeReports()
	rememberNodeReport(probeConfigResponse{Role: "probe", ClusterNodes: []ClusterNode{{Name: "core-1", Addr: "a:1"}}})
	rememberNodeReport(probeConfigResponse{Role: "core-2"})
	rememberNodeReport(probeConfigResponse{Role: "core-1", ClusterNodes: []ClusterNode{{Name: "core-1", Addr: "a:1"}}})
	got := takeNodeReports()
	if len(got) != 1 || got[0].Role != "core-1" {
		t.Fatalf("got %v", got)
	}
	if len(takeNodeReports()) != 0 {
		t.Fatal("reports not cleared after take")
	}
}
