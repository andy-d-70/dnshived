// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/leasesync"
)

func TestDHCPLeaseViews_LongerLeaseWins(t *testing.T) {
	a := New(config.RoleCore1, "test", 1, "psk", t.TempDir(), nil, nil)
	a.localDHCPLeases.Upsert(leasesync.SyncedLease{MAC: "aa:00:00:00:00:01", IP: "10.0.0.5", ExpiresAt: 1000})
	a.peerDHCPLeases.Upsert(leasesync.SyncedLease{MAC: "aa:00:00:00:00:02", IP: "10.0.0.6", ExpiresAt: 5000})
	a.storeDHCPLeases = []leasesync.SyncedLease{
		{MAC: "AA:00:00:00:00:01", IP: "10.0.0.9", ExpiresAt: 2000, Hostname: "moved"},
		{MAC: "aa:00:00:00:00:02", IP: "10.0.0.7", ExpiresAt: 3000},
		{MAC: "aa:00:00:00:00:03", IP: "10.0.0.8"},
	}
	local, peer := a.dhcpLeaseViews()
	ips := map[string]string{}
	for _, l := range append(local, peer...) {
		if prev, dup := ips[l.MAC]; dup {
			t.Fatalf("MAC %s twice (%s, %s)", l.MAC, prev, l.IP)
		}
		ips[l.MAC] = l.IP
	}
	if len(local) != 0 || ips["AA:00:00:00:00:01"] != "10.0.0.9" {
		t.Fatalf("the store's longer lease replaces a stale dnsmasq entry: local %v, all %v", local, ips)
	}
	if ips["aa:00:00:00:00:02"] != "10.0.0.6" {
		t.Fatalf("a dnsmasq lease that runs longer stays: %v", ips)
	}
	if ips["aa:00:00:00:00:03"] != "10.0.0.8" {
		t.Fatalf("a lease only the store knows is added: %v", ips)
	}
	names := a.DHCPLeaseNames()
	if len(names) != 3 {
		t.Fatalf("one entry per MAC for DNS: %v", names)
	}
	if got := a.MergedDHCPLeaseSnapshot(); len(got) != 2 {
		t.Fatalf("the peer lease exchange keeps dnsmasq's leases only: %v", got)
	}
	res := mergeReservations(nil, local, peer)
	if len(res) != 3 {
		t.Fatalf("every store lease is pinned in dnsmasq's hosts file too: %v", res)
	}
}

func TestRunsLonger(t *testing.T) {
	for _, tc := range []struct {
		a, b int64
		want bool
	}{{0, 5, true}, {5, 0, false}, {0, 0, false}, {6, 5, true}, {5, 5, false}} {
		if got := runsLonger(tc.a, tc.b); got != tc.want {
			t.Errorf("runsLonger(%d, %d) = %v", tc.a, tc.b, got)
		}
	}
}

func TestSetStoreDHCPLeases_SkipsReservations(t *testing.T) {
	scopes := map[string]config.ScopeConfig{"office": {Reservations: []config.Reservation{{MAC: "aa:00:00:00:00:01", IP: "10.0.0.5"}}}}
	a := New(config.RoleCore1, "test", 1, "psk", t.TempDir(), scopes, nil)
	a.SetStoreDHCPLeases([]leasesync.SyncedLease{{MAC: "AA:00:00:00:00:01", IP: "10.0.0.5"}, {MAC: "aa:00:00:00:00:02", IP: "10.0.0.6"}})
	if len(a.storeDHCPLeases) != 1 || a.storeDHCPLeases[0].MAC != "aa:00:00:00:00:02" {
		t.Fatalf("a reserved MAC keeps its configured name: %v", a.storeDHCPLeases)
	}
}
