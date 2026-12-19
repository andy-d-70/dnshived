// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestServeScope_LeavesOutOnlyTheBadItem(t *testing.T) {
	cluster := config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {
		Parent: "trunk1", VLANID: 10, VIP: "10.0.10.254/24", NodeIP: "10.0.10.2/24", Gateway: "10.0.10.1",
		DHCPRange: [2]string{"10.0.10.100", "10.0.10.200"}, ClientDNSServer: "10.0.10.254,nonsense",
		Reservations: []config.Reservation{
			{MAC: "00:00:00:00:00:01", IP: "10.0.10.20"},
			{MAC: "00:00:00:00:00:02", IP: "10.0.10.20"},
			{MAC: "00:00:00:00:00:03", IP: "10.9.9.9"},
			{MAC: "00:00:00:00:00:04", IP: "10.0.10.24", LeaseTime: "soon"},
			{MAC: "00:00:00:00:00:05", IP: "10.0.10.25", LeaseTime: "900w"},
			{MAC: "00:00:00:00:00:06", IP: "not-an-address"},
			{MAC: "00:00:00:00:00:07", IP: "10.0.10.27"},
		},
	}}}
	if _, why := serveScope(cluster, "office", Options{LeaseSync: true}); why == "" {
		t.Fatal("strict mode accepted the scope")
	}
	var skipped []string
	got, why := serveScope(cluster, "office", Options{LeaseSync: true, SkipBadOptions: true, Skipped: &skipped})
	if why != "" {
		t.Fatalf("scope refused: %s", why)
	}
	if len(got.Reservations) != 2 || got.Reservations[0].MAC != "00:00:00:00:00:01" || got.Reservations[1].MAC != "00:00:00:00:00:07" {
		t.Fatalf("served reservations: %+v", got.Reservations)
	}
	if len(got.DNSServers) != 1 || len(skipped) != 6 {
		t.Fatalf("dns %v, skipped %d:\n%s", got.DNSServers, len(skipped), strings.Join(skipped, "\n"))
	}
	if n := len(SkippedOptions(cluster)); n != 6 {
		t.Fatalf("SkippedOptions = %d", n)
	}
}
