// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"net/netip"
	"slices"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
)

func followCluster() *config.Cluster {
	const mac = "02:00:00:00:00:01"
	return &config.Cluster{Scopes: map[string]config.ScopeConfig{
		"a": {Reservations: []config.Reservation{{MAC: mac, IP: "10.0.1.5", Hostname: "printer"}, {MAC: "02:00:00:00:00:02", IP: "10.0.1.6", Hostname: "fixed"}}},
		"b": {Reservations: []config.Reservation{{MAC: mac, IP: "10.0.2.5", Hostname: "printer"}}},
	}}
}

func published(names []ReservedName) []string {
	var out []string
	for _, n := range names {
		out = append(out, n.Name+" "+n.IP.String())
	}
	return out
}

func TestPlanNamesFollowTheNewestLease(t *testing.T) {
	lease := func(mac, ip string, at int64, held bool) DeviceLease {
		return DeviceLease{MAC: mac, IP: netip.MustParseAddr(ip), At: at, Held: held}
	}
	shelf := []config.Reservation{{MAC: "02:00:00:00:00:03", IP: "10.0.1.9", Names: []string{"camera"}}, {MAC: "02:00:00:00:00:04", IP: "10.0.1.10", Hostname: "quiet"}}
	for _, tc := range []struct {
		name   string
		leases []DeviceLease
		want   []string
	}{
		{"never leased", nil, []string{"fixed 10.0.1.6"}},
		{"held in b", []DeviceLease{lease("02:00:00:00:00:01", "10.0.1.5", 9, false), lease("02:00:00:00:00:01", "10.0.2.5", 5, true)}, []string{"fixed 10.0.1.6", "printer 10.0.2.5"}},
		{"away keeps the last", []DeviceLease{lease("02:00:00:00:00:01", "10.0.1.5", 9, false), lease("02:00:00:00:00:01", "10.0.2.5", 5, false)}, []string{"fixed 10.0.1.6", "printer 10.0.1.5"}},
		{"shelf names of a dynamic client", []DeviceLease{lease("02:00:00:00:00:03", "10.0.3.3", 1, true)}, []string{"fixed 10.0.1.6", "camera 10.0.3.3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := published(PlanNames(followCluster(), shelf, "").Resolve(func() []DeviceLease { return tc.leases }))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPlanNamesUnderTheDomain(t *testing.T) {
	leases := func() []DeviceLease {
		return []DeviceLease{{MAC: "02:00:00:00:00:01", IP: netip.MustParseAddr("10.0.2.5"), At: 1, Held: true}}
	}
	spec := &dnsanswer.Spec{RRs: []dnsanswer.RR{{Owner: "fixed.lan", Type: dnsanswer.TypeA, TTL: 60, RData: []byte{192, 0, 2, 1}}}}
	MergeReserved(spec, PlanNames(followCluster(), nil, "lan").Resolve(leases), 60)
	ttl := map[string][]uint32{}
	for _, rr := range spec.RRs {
		ttl[rr.Owner] = append(ttl[rr.Owner], rr.TTL)
	}
	if !slices.Equal(ttl["printer"], []uint32{0}) || !slices.Equal(ttl["printer.lan"], []uint32{0}) {
		t.Fatalf("a following name has a TTL of 0 under both forms: %v", ttl)
	}
	if len(ttl["fixed.lan"]) != 1 {
		t.Fatalf("a record entered by hand got a second address: %v", ttl["fixed.lan"])
	}
	if n := len(ttl[dnsanswer.ReverseName(netip.MustParseAddr("10.0.2.5"))]); n != 1 {
		t.Fatalf("%d reverse records, want the bare name only", n)
	}
}
