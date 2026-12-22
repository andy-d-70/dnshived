// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
)

func TestDeviceNamesOfJoinsReservationsAndShelf(t *testing.T) {
	c := config.Cluster{
		LocalDomains:     []config.LocalDomain{{Name: "example.lan"}},
		Scopes:           map[string]config.ScopeConfig{"a": {Reservations: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.0.1.5", Hostname: "printer"}}}},
		ReservationShelf: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.0.1.5", Names: []string{"scan.other.lan"}}},
	}
	got := deviceNamesOf(c)
	if g := got.Given["02:00:00:00:00:01"]; g != "printer.example.lan, scan.other.lan" {
		t.Fatalf("given = %q", g)
	}
	if s := got.Shelf["02:00:00:00:00:01"]; s != "scan.other.lan" {
		t.Fatalf("shelf = %q", s)
	}
}

func TestWithDeviceNames(t *testing.T) {
	shelf := []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.0.1.5", Hostname: "keep", Names: []string{"old"}}}
	list, next, was, changed := withDeviceNames(shelf, "02:00:00:00:00:01", "", parseNames("New, new ; two"))
	if !changed || was == nil || was.Names[0] != "old" || next.Hostname != "keep" || len(list) != 1 || len(next.Names) != 2 {
		t.Fatalf("list=%+v next=%+v was=%+v", list, next, was)
	}
	if shelf[0].Names[0] != "old" {
		t.Fatal("the shelf read was changed")
	}
	list, next, was, changed = withDeviceNames(shelf, "02:00:00:00:00:02", "10.0.1.7", []string{"cam"})
	if !changed || was != nil || len(list) != 2 || next.IP != "10.0.1.7" {
		t.Fatalf("list=%+v next=%+v", list, next)
	}
	if _, _, _, changed = withDeviceNames(shelf, "02:00:00:00:00:02", "10.0.1.7", nil); changed {
		t.Fatal("no names must not add an entry")
	}
}
