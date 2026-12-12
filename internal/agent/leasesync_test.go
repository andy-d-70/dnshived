// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"fmt"
	"os/user"
	"strings"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/leasesync"
)

func requireDnshivedGroup(t *testing.T) {
	t.Helper()
	if _, err := user.LookupGroup("dnshived"); err != nil {
		t.Skipf("no \"dnshived\" group on this host, skipping: %v", err)
	}
}

func TestMergeReservations_RealReservationWinsOverSameMACShadow(t *testing.T) {
	real := []config.Reservation{{MAC: "AA:BB:CC:DD:EE:01", IP: "10.0.0.5", Hostname: "printer"}}
	local := []leasesync.SyncedLease{{MAC: "aa:bb:cc:dd:ee:01", IP: "10.0.0.99"}} // same MAC, different case, different IP
	got := mergeReservations(real, local, nil)
	if len(got) != 1 {
		t.Fatalf("mergeReservations() = %v, want exactly one entry (real wins)", got)
	}
	if got[0].IP != "10.0.0.5" || got[0].Hostname != "printer" {
		t.Errorf("mergeReservations()[0] = %+v, want the real reservation untouched", got[0])
	}
}

// TestMergeReservations_LocalAndPeerBothIncludedWhenDistinct confirms the
// normal, non-colliding case still surfaces every shadow entry.
func TestMergeReservations_LocalAndPeerBothIncludedWhenDistinct(t *testing.T) {
	local := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.1"}}
	peer := []leasesync.SyncedLease{{MAC: "bb:bb", IP: "10.0.0.2"}}
	got := mergeReservations(nil, local, peer)
	if len(got) != 2 {
		t.Fatalf("mergeReservations() = %v, want both entries present", got)
	}
}

// TestMergeReservations_LocalWinsOverPeerOnSameMAC covers the defensive
// same-MAC-in-both-stores case.
func TestMergeReservations_LocalWinsOverPeerOnSameMAC(t *testing.T) {
	local := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.1"}}
	peer := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.9"}}
	got := mergeReservations(nil, local, peer)
	if len(got) != 1 {
		t.Fatalf("mergeReservations() = %v, want exactly one entry for the colliding MAC", got)
	}
	if got[0].IP != "10.0.0.1" {
		t.Errorf("mergeReservations()[0].IP = %q, want local's own value 10.0.0.1 to win", got[0].IP)
	}
}

func TestMacHasRealReservation_TrueForConfiguredMAC(t *testing.T) {
	scopes := map[string]config.ScopeConfig{
		"office": {Reservations: []config.Reservation{{MAC: "AA:BB:CC:DD:EE:01", IP: "10.0.0.5"}}},
	}
	a := New(config.RoleCore1, "test-worker-a", 1, "psk", "/tmp", scopes, nil)
	if !a.macHasRealReservation("aa:bb:cc:dd:ee:01") {
		t.Error("macHasRealReservation() = false for a MAC with a real reservation (case-insensitive), want true")
	}
	if a.macHasRealReservation("ff:ff:ff:ff:ff:ff") {
		t.Error("macHasRealReservation() = true for an unrelated MAC, want false")
	}
}

// TestDynamicDNSHosts_PublishesHostnamedLease checks a lease's DHCP
// hostname is published to DNS.
func TestDynamicDNSHosts_PublishesHostnamedLease(t *testing.T) {
	local := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.5", Hostname: "laptop1"}}
	got, _ := dynamicDNSHosts(nil, nil, local, nil)
	if len(got) != 1 || got[0].Hostname != "laptop1" || got[0].IP != "10.0.0.5" {
		t.Fatalf("dynamicDNSHosts() = %+v, want one entry (laptop1, 10.0.0.5)", got)
	}
}

// TestDynamicDNSHosts_SkipsLeaseWithNoHostname covers the common case
// (most clients never send option 12) — no name, nothing to publish.
func TestDynamicDNSHosts_SkipsLeaseWithNoHostname(t *testing.T) {
	local := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.5"}}
	if got, _ := dynamicDNSHosts(nil, nil, local, nil); len(got) != 0 {
		t.Errorf("dynamicDNSHosts() = %+v, want empty for a hostname-less lease", got)
	}
}

func TestDynamicDNSHosts_SkipsMACWithRealReservation(t *testing.T) {
	scopes := map[string]config.ScopeConfig{
		"office": {Reservations: []config.Reservation{{MAC: "AA:AA", IP: "10.0.0.5"}}},
	}
	local := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.5", Hostname: "laptop1"}}
	if got, _ := dynamicDNSHosts(scopes, nil, local, nil); len(got) != 0 {
		t.Errorf("dynamicDNSHosts() = %+v, want empty — this MAC's own address is already reserved", got)
	}
}

func TestDynamicDNSHosts_SkipsNameCollidingWithStaticContent(t *testing.T) {
	lease := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.5", Hostname: "nas1"}}

	t.Run("scope DNSRecords", func(t *testing.T) {
		scopes := map[string]config.ScopeConfig{
			"office": {DNSRecords: []config.DNSRecord{{Name: "nas1", Type: "A", Value: "10.0.0.99"}}},
		}
		if got, _ := dynamicDNSHosts(scopes, nil, lease, nil); len(got) != 0 {
			t.Errorf("dynamicDNSHosts() = %+v, want empty — name collides with a scope DNS record", got)
		}
	})
	t.Run("another reservation's Hostname", func(t *testing.T) {
		scopes := map[string]config.ScopeConfig{
			"office": {Reservations: []config.Reservation{{MAC: "BB:BB", IP: "10.0.0.6", Hostname: "nas1"}}},
		}
		if got, _ := dynamicDNSHosts(scopes, nil, lease, nil); len(got) != 0 {
			t.Errorf("dynamicDNSHosts() = %+v, want empty — name collides with a different MAC's real reservation", got)
		}
	})
	t.Run("GlobalDNSRecords", func(t *testing.T) {
		global := []config.DNSRecord{{Name: "nas1", Type: "A", Value: "10.0.0.99"}}
		if got, _ := dynamicDNSHosts(nil, global, lease, nil); len(got) != 0 {
			t.Errorf("dynamicDNSHosts() = %+v, want empty — name collides with a global DNS record", got)
		}
	})
}

// TestDynamicDNSHosts_LocalWinsOverPeerOnSameMAC mirrors
// TestMergeReservations_LocalWinsOverPeerOnSameMAC exactly, for the
// DNS-publishing side.
func TestDynamicDNSHosts_LocalWinsOverPeerOnSameMAC(t *testing.T) {
	local := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.1", Hostname: "local-name"}}
	peer := []leasesync.SyncedLease{{MAC: "aa:aa", IP: "10.0.0.9", Hostname: "peer-name"}}
	got, _ := dynamicDNSHosts(nil, nil, local, peer)
	if len(got) != 1 || got[0].Hostname != "local-name" {
		t.Fatalf("dynamicDNSHosts() = %+v, want local's own entry to win", got)
	}
}

// TestReleaseLease_UnconfiguredScopeErrors and
// TestReleaseLease_ScopeWithNoNodeIPErrors cover ReleaseLease's own
// giaddr-resolution error paths.
func TestReleaseLease_UnconfiguredScopeErrors(t *testing.T) {
	a := New(config.RoleCore1, "test-worker-a", 1, "psk", t.TempDir(), nil, nil)
	if err := a.ReleaseLease("no-such-scope", "aa:aa", "10.0.0.5"); err == nil {
		t.Error("expected an error for a scope this node doesn't have configured")
	}
}

func TestReleaseLease_ScopeWithNoNodeIPErrors(t *testing.T) {
	scopes := map[string]config.ScopeConfig{"office": {}}
	a := New(config.RoleCore1, "test-worker-a", 1, "psk", t.TempDir(), scopes, nil)
	if err := a.ReleaseLease("office", "aa:aa", "10.0.0.5"); err == nil {
		t.Error("expected an error for a scope with no node_ip on this node")
	}
}

func TestDynamicDNSHosts_ExtraNameOfAReservationIsTaken(t *testing.T) {
	t.Parallel()
	scopes := map[string]config.ScopeConfig{"office": {Reservations: []config.Reservation{{MAC: "02:00:00:00:00:10", IP: "10.0.0.10", Hostname: "nas", Names: []string{"files"}}}}}
	lease := []leasesync.SyncedLease{{MAC: "02:00:00:00:00:99", IP: "10.0.0.99", Hostname: "Files"}}
	got, refused := dynamicDNSHosts(scopes, nil, lease, nil)
	if len(got) != 0 || len(refused) != 1 {
		t.Fatalf("published %+v refused %v, want the name refused", got, refused)
	}
}

func TestDynamicDNSHosts_EarlierLeaseKeepsTheName(t *testing.T) {
	t.Parallel()
	older := leasesync.SyncedLease{MAC: "02:00:00:00:00:02", IP: "10.0.0.2", Hostname: "laptop", LeasedAt: 100}
	newer := leasesync.SyncedLease{MAC: "02:00:00:00:00:01", IP: "10.0.0.1", Hostname: "LAPTOP", LeasedAt: 200}
	unknown := leasesync.SyncedLease{MAC: "02:00:00:00:00:00", IP: "10.0.0.3", Hostname: "laptop"}
	for name, views := range map[string][2][]leasesync.SyncedLease{
		"older local": {{older}, {newer, unknown}},
		"older peer":  {{newer, unknown}, {older}},
	} {
		got, refused := dynamicDNSHosts(nil, nil, views[0], views[1])
		if len(got) != 1 || got[0].IP != "10.0.0.2" || len(refused) != 2 {
			t.Errorf("%s: published %+v refused %v, want only 10.0.0.2", name, got, refused)
		}
	}
}

func TestDynamicDNSHosts_DomainRecordsAndBadNames(t *testing.T) {
	t.Parallel()
	domains := []config.LocalDomain{{Name: "demo.lan", Records: []config.LocalDomainHost{
		{Host: "web", Type: "A", Value: "10.0.0.1"}, {Host: "off", Type: "A", Value: "10.0.0.2", Disabled: true},
	}}}
	var lease []leasesync.SyncedLease
	for i, name := range []string{"web.demo.lan", "OFF.demo.lan.", "printer web.demo.lan", "x\n10.6.6.6 bank.lan", "-", "a..b", "ok-name_1", "host.other.lan"} {
		lease = append(lease, leasesync.SyncedLease{MAC: fmt.Sprintf("02:00:00:00:00:%02x", i), IP: fmt.Sprintf("10.0.0.%d", 100+i), Hostname: name})
	}
	got, refused := dynamicDNSHosts(nil, domainNames(domains), lease, nil)
	var names []string
	for _, e := range got {
		names = append(names, e.Hostname)
	}
	if strings.Join(names, ",") != "ok-name_1,host.other.lan" || len(refused) != 6 {
		t.Errorf("published %q, refused %d: %q", names, len(refused), refused)
	}
}

// Two clients with one name: every core must pick the same one, also a core whose own entry lacks the lease time
// that a peer's copy has.
func TestDynamicDNSHosts_TheLeaseTimeKnownAnywhereCounts(t *testing.T) {
	t.Parallel()
	a := leasesync.SyncedLease{MAC: "02:00:00:00:00:0b", IP: "10.0.0.11", Hostname: "laptop", LeasedAt: 100}
	b := leasesync.SyncedLease{MAC: "02:00:00:00:00:0a", IP: "10.0.0.10", Hostname: "laptop", LeasedAt: 200}
	aNoTime := a
	aNoTime.LeasedAt = 0
	otherAddress := a
	otherAddress.IP, otherAddress.LeasedAt = "10.0.0.99", 1
	for name, views := range map[string][2][]leasesync.SyncedLease{
		"knows both":                             {{a, b}, nil},
		"own entry lacks it":                     {{aNoTime, b}, {a}},
		"only peers know":                        {{aNoTime}, {a, b}},
		"time of another address does not count": {{a, b}, {otherAddress}},
	} {
		got, _ := dynamicDNSHosts(nil, nil, views[0], views[1])
		if len(got) != 1 || got[0].IP != "10.0.0.11" {
			t.Errorf("%s: %+v, want the earlier lease (10.0.0.11)", name, got)
		}
	}
}
