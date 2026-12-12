package main

import (
	"slices"
	"testing"

	"dnshived/internal/config"
)

func TestDNSVoters(t *testing.T) {
	tests := []struct {
		name  string
		role  string
		peers []string
		want  []string
	}{
		{"single core: the same three roles, so a core joining later changes nothing", "core-1", nil, []string{"core-1", "core-2", "core-3"}},
		{"single core of another role", "core-3", nil, []string{"core-1", "core-2", "core-3"}},
		{"core-3 in a two-core cluster (core-2 removed)", "core-3", []string{"192.0.2.55:9443"}, []string{"core-1", "core-2", "core-3"}},
		{"core-1 in a two-core cluster", "core-1", []string{"192.0.2.26:9443"}, []string{"core-1", "core-2", "core-3"}},
		{"three cores", "core-2", []string{"a:9443", "b:9443"}, []string{"core-1", "core-2", "core-3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dnsVoters(&config.Cluster{Role: tt.role, Peers: tt.peers})
			if !slices.Equal(got, tt.want) {
				t.Errorf("dnsVoters = %v, want %v", got, tt.want)
			}
			if !slices.Contains(got, tt.role) {
				t.Errorf("this core's own role %s does not vote: its journal and stores would stay off", tt.role)
			}
		})
	}
}

func TestStoreMajority_FollowsTheConfiguredCores(t *testing.T) {
	prev := currentConfig.Load()
	t.Cleanup(func() { currentConfig.Store(prev) })
	for _, tt := range []struct {
		peers []string
		want  int
	}{
		{nil, 1},
		{[]string{"192.0.2.2:9443"}, 2},
		{[]string{"192.0.2.2:9443", "192.0.2.3:9443"}, 2},
	} {
		currentConfig.Store(&config.Cluster{Role: "core-1", Peers: tt.peers})
		if got := storeMajority(); got != tt.want {
			t.Errorf("%d configured peer(s): storeMajority = %d, want %d", len(tt.peers), got, tt.want)
		}
	}
}
