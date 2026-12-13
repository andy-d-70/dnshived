// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"net/netip"
	"testing"
)

func TestLeaseRRs_NamesNoClientMayTake(t *testing.T) {
	var leases []LeaseName
	for i, n := range []string{"wpad.lan", "WPAD.lan", "isatap.lan", "localhost", "wpad-laptop.lan"} {
		leases = append(leases, LeaseName{Name: n, IP: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), MAC: n})
	}
	rrs, out := LeaseRRs(func(string) bool { return false }, leases, 60)
	for _, rr := range rrs {
		if rr.Owner != "wpad-laptop.lan" && rr.Type == 1 {
			t.Errorf("published %s", rr.Owner)
		}
	}
	if len(out) != 4 || len(rrs) == 0 {
		t.Errorf("%d refused, %d records", len(out), len(rrs))
	}
}
