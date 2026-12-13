// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"slices"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/dnscentralrender"
	"dnshived/internal/leasesync"
)

func TestGeneratedDNSHosts(t *testing.T) {
	t.Parallel()
	scopes := map[string]config.ScopeConfig{"s": {
		DNSRecords: []config.DNSRecord{{Name: "dhcp-10-0-0-4.", Type: "A", Value: "10.9.9.9"}},
		Reservations: []config.Reservation{
			{MAC: "02:00:00:00:00:01", IP: "10.0.0.1", Hostname: "printer"},
			{MAC: "02:00:00:00:00:02", IP: "10.0.0.2"},
		},
	}}
	published := []dnscentralrender.DynamicHostEntry{{Hostname: "laptop", IP: "10.0.0.3"}}
	local := []leasesync.SyncedLease{
		{MAC: "02:00:00:00:00:01", IP: "10.0.0.1"},
		{MAC: "02:00:00:00:00:03", IP: "10.0.0.3", Hostname: "laptop"},
		{MAC: "02:00:00:00:00:04", IP: "10.0.0.4"},
		{MAC: "02:00:00:00:00:05", IP: "10.0.0.5"},
	}
	peer := []leasesync.SyncedLease{{MAC: "02:00:00:00:00:05", IP: "10.0.0.5"}, {MAC: "02:00:00:00:00:06", IP: "2001:db8::6"}, {MAC: "02:00:00:00:00:07", IP: "junk"}}
	var got []string
	for _, e := range generatedDNSHosts(scopes, nil, published, local, peer) {
		got = append(got, e.Hostname+" "+e.IP)
	}
	want := []string{"dhcp-10-0-0-2 10.0.0.2", "dhcp-10-0-0-5 10.0.0.5"}
	if !slices.Equal(got, want) {
		t.Fatalf("generated %q, want %q (not: named, taken by a configured name, IPv6, unreadable)", got, want)
	}
}
