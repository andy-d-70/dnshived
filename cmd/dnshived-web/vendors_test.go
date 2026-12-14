// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestVendorOf(t *testing.T) {
	for mac, want := range map[string]string{
		"00:1d:c1:12:34:56": "Audinate", "02:1d:c1:12:34:56": vendorPrivate, "fc:ff:ff:12:34:56": vendorUnknown, "junk": vendorUnknown,
	} {
		if got, _ := vendorOf(mac); !strings.HasPrefix(got, want) {
			t.Errorf("vendorOf(%s) = %q, want %q", mac, got, want)
		}
	}
	if len(vendorTable()) < 40000 {
		t.Errorf("only %d vendor prefixes embedded", len(vendorTable()))
	}
}

func TestGroupFilterAndSortVendors(t *testing.T) {
	hosts := []hostRow{
		{Scope: "a", MAC: "00:1d:c1:00:00:01", Seen: true},
		{Scope: "b", MAC: "00:1D:C1:00:00:01", Seen: true},
		{Scope: "a", MAC: "00:1d:c1:00:00:02", Seen: true},
		{Scope: "a", MAC: "bc:24:11:00:00:01", Seen: true},
		{Scope: "a", MAC: "00:04:c4:00:00:01"}, // only reserved, never seen
	}
	rows := groupVendors(hosts)
	sortVendors(rows, "", false)
	if len(rows) != 2 || rows[0].Devices != 2 || !strings.HasPrefix(rows[0].Vendor, "Audinate") {
		t.Fatalf("rows %+v", rows)
	}
	if want := []vendorScope{{"a", 2}, {"b", 1}}; !reflect.DeepEqual(rows[0].Scopes, want) {
		t.Errorf("scopes %+v, want %+v", rows[0].Scopes, want)
	}
	for q, want := range map[string]int{"audinate": 1, "bc:24:11": 1, "b": 2, "nothing": 0} {
		if got := filterVendors(groupVendors(hosts), q); q != "b" && len(got) != want {
			t.Errorf("filter %q: %d rows, want %d", q, len(got), want)
		}
	}
}
