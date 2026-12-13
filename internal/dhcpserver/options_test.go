// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"encoding/hex"
	"testing"
)

func TestConditionalOptions(t *testing.T) {
	reserved := [6]byte{2, 0, 0, 0, 0, 0x0b}
	options := []ExtraOption{
		{Code: 1, Hex: "ffff0000"},
		{Code: 43, Hex: "0601ff", VendorClass: "PXEClient"},
		{Code: 224, Hex: "01"},
		{Code: 224, Hex: "02", Known: "yes"},
		{Code: 225, Hex: "03", Known: "no"},
		{Code: 3, Suppress: true, Known: "yes"},
	}
	e, _ := newTestEngine(t, func(c *Config) {
		sc := &c.Scopes[0]
		sc.Options = options
		sc.Reservations = append(sc.Reservations, Reservation{MAC: "02:00:00:00:00:0b", IP: sc.RangeEnd})
	})
	ask := func(mac [6]byte, class string) map[uint8][]byte {
		t.Helper()
		opts := map[uint8][]byte{}
		if class != "" {
			opts[optVendorClass] = []byte(class)
		}
		return decodeReply(t, e.Handle(req(Discover, mac, opts), office)).Options
	}
	plain := ask(macA, "")
	known := ask(reserved, "PXEClient:Arch:00000")
	for _, tc := range []struct {
		name string
		opts map[uint8][]byte
		code uint8
		want string // "-" = absent
	}{
		{"netmask override", plain, optSubnetMask, "ffff0000"},
		{"no class, no vendor option", plain, 43, "-"},
		{"unknown client", plain, 224, "01"},
		{"tagged for unknown", plain, 225, "03"},
		{"vendor option", known, 43, "0601ff"},
		{"class is echoed", known, optVendorClass, hex.EncodeToString([]byte("PXEClient:Arch:00000"))},
		{"reserved client gets its own value", known, 224, "02"},
		{"not tagged for reserved", known, 225, "-"},
		{"router removed for reserved", known, optRouter, "-"},
	} {
		v, ok := tc.opts[tc.code]
		if got := map[bool]string{true: hex.EncodeToString(v), false: "-"}[ok]; got != tc.want {
			t.Errorf("%s: option %d = %s, want %s", tc.name, tc.code, got, tc.want)
		}
	}
	if _, ok := plain[optRouter]; !ok {
		t.Error("the router is missing for an unknown client")
	}
}

func TestOfferHoldShortensUnderAFlood(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	sc := e.byName["office"]
	if got := e.holdFor(sc); got != DefaultOfferHold {
		t.Fatalf("calm: %v", got)
	}
	size := int(sc.end - sc.start + 1)
	for i := range max(16, size/2) + 1 {
		sc.offers[sc.start+uint32(i)] = offer{key: "x"}
	}
	if got := e.holdFor(sc); got != crowdedOfferHold {
		t.Fatalf("flooded: %v", got)
	}
}

func TestScopeStats(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	dora(t, e, macA, nil)
	e.Handle(req(Discover, macB, nil), office)
	st := e.ScopeStats()["office"]
	if st.Discovers != 2 || st.Offers != 2 || st.Requests != 1 || st.Acks != 1 || st.Active != 1 || st.Offered != 1 || st.Pool <= 0 {
		t.Fatalf("%+v", st)
	}
}
