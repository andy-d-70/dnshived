// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"slices"
	"testing"

	"dnshived/internal/config"
)

func findingsCluster() config.Cluster {
	return config.Cluster{
		OwnServers:    true,
		ScopeDefaults: &config.ScopeDefaults{Upstream: []string{"192.0.2.53", "resolver.example"}},
		Scopes: map[string]config.ScopeConfig{"office": {
			VIP: "10.1.0.1/24", Gateway: "10.1.0.254", DHCPRange: [2]string{"10.1.0.100", "10.1.0.200"},
			DHCPLeaseTime: "2x",
			Reservations: []config.Reservation{
				{MAC: "02:00:00:00:00:01", IP: "10.1.0.20"},
				{MAC: "02:00:00:00:00:02", IP: "10.1.0.20"},
				{MAC: "02:00:00:00:00:03", IP: "10.9.0.5"},
			},
		}},
	}
}

func TestFindings(t *testing.T) {
	var got []string
	for _, f := range Findings(findingsCluster()) {
		got = append(got, f.Kind+" "+f.Value)
	}
	want := []string{"lease_time 2x", "reservation 10.1.0.20", "reservation 10.9.0.5", "upstream resolver.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("findings %q, want %q", got, want)
	}
}

func TestFindingsLeaveTheScopeAnswered(t *testing.T) {
	var skipped []string
	s, why := serveScope(withNodeIP(findingsCluster()), "office", Options{LeaseSync: true, SkipBadOptions: true, Skipped: &skipped})
	if why != "" {
		t.Fatalf("the scope is not answered: %s", why)
	}
	if len(s.Reservations) != 1 || len(skipped) != 3 {
		t.Fatalf("reservations %v, skipped %q", s.Reservations, skipped)
	}
	if ServeCheck(withNodeIP(findingsCluster()), "office") == "" {
		t.Fatal("the strict check must still refuse")
	}
}

func withNodeIP(c config.Cluster) config.Cluster {
	sc := c.Scopes["office"]
	sc.NodeIP = "10.1.0.11/24"
	c.Scopes["office"] = sc
	return c
}

func TestNewFindings(t *testing.T) {
	live, next := findingsCluster(), findingsCluster()
	sc := next.Scopes["office"]
	sc.Reservations = append(sc.Reservations, config.Reservation{MAC: "02:00:00:00:00:04", IP: "10.1.0.20"})
	next.Scopes["office"] = sc
	got := NewFindings(live, next)
	if len(got) != 1 || got[0].Reservation.MAC != "02:00:00:00:00:04" {
		t.Fatalf("new findings %+v", got)
	}
}
