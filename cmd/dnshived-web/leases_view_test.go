// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestStaticFromLeases_SkipsConflicts(t *testing.T) {
	t.Parallel()
	sc := config.ScopeConfig{VIP: "10.0.0.1/24", Reservations: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.0.0.10", Hostname: "nas", Names: []string{"files"}}}}
	n := 0
	out, added, notes := staticFromLeases(sc, []leaseRow{
		{MAC: "02:00:00:00:00:02", IP: "10.0.0.20", Hostname: "laptop"},
		{MAC: "02:00:00:00:00:03", IP: "10.0.0.10", Hostname: "taken-ip"},
		{MAC: "02:00:00:00:00:01", IP: "10.0.0.30", Hostname: "has-one"},
		{MAC: "02:00:00:00:00:04", IP: "10.0.0.40", Hostname: "Files"},
		{MAC: "02:00:00:00:00:05", IP: "10.0.0.50", Hostname: "bad name!"},
		{MAC: "02:00:00:00:00:06", IP: "10.0.0.60", Hostname: "LAPTOP"},
		{MAC: "02:00:00:00:00:07", IP: "10.9.0.1"},
	}, func() string { n++; return fmt.Sprintf("r-%d", n) })
	if added != 4 || len(out.Reservations) != 5 || len(sc.Reservations) != 1 {
		t.Fatalf("added %d, reservations %+v", added, out.Reservations)
	}
	names := []string{}
	for _, r := range out.Reservations[1:] {
		names = append(names, r.Hostname)
	}
	if got := strings.Join(names, ","); got != "laptop,,," {
		t.Errorf("names %q: a taken or invalid name must be left off", got)
	}
	if len(notes) != 6 {
		t.Errorf("notes %+v", notes)
	}
}

func TestWithoutReservations(t *testing.T) {
	t.Parallel()
	kept, removed := withoutReservations([]config.Reservation{{IP: "a"}, {IP: "b"}, {IP: "c"}}, []string{"b", "z"})
	if len(kept) != 2 || len(removed) != 1 || removed[0].IP != "b" {
		t.Errorf("kept %+v removed %+v", kept, removed)
	}
}

func TestWriteCSV_NeutralisesFormulas(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	writeCSV(w, "x", []string{"ip", "hostname"}, [][]string{{"10.0.0.1", "=cmd|' /C calc'!A1"}, {"10.0.0.2", "@x"}, {"10.0.0.3", "plain"}})
	body := w.Body.String()
	for _, want := range []string{"'=cmd", "'@x", "10.0.0.3,plain"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
}

func TestScopeDetail_ReservationsFirstThenDynamicLeases(t *testing.T) {
	t.Parallel()
	data := scopeDetailData{Scope: "office", ConfigOK: true,
		EditScope: config.ScopeConfig{Reservations: []config.Reservation{{MAC: "02:00:00:00:00:10", IP: "10.0.0.10", Hostname: "nas", Names: []string{"files"}, ID: "r-1"}}},
		Leases:    []leaseRow{{MAC: "02:00:00:00:01:00", IP: "10.0.0.100", HostnameDisplay: "laptop", Hostname: "laptop"}, {MAC: "02:00:00:00:00:10", IP: "10.0.0.10", Static: true}},
	}
	var b strings.Builder
	if err := scopeDetailTmpl.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	res, lease := strings.Index(out, "Static reservations (1)"), strings.Index(out, "Dynamic leases (1)")
	if res < 0 || lease < res {
		t.Fatalf("reservations at %d, leases at %d", res, lease)
	}
	for _, want := range []string{`data-sel="res-office" value="10.0.0.10"`, `data-sel="lease-office" value="10.0.0.100"`, "files", "r-1", `action="/scopes/office/leases/release"`, `action="/scopes/office/reservations/delete"`, `action="/scopes/office/reservations/change-mac"`} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}
