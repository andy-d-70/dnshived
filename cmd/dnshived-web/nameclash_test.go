// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func clashCluster() config.Cluster {
	return config.Cluster{
		LocalDomains:     []config.LocalDomain{{Name: "example.lan"}},
		GlobalDNSRecords: []config.DNSRecord{{Name: "gateway.example.lan", Type: "A", Value: "192.0.2.1"}},
		Scopes: map[string]config.ScopeConfig{"a": {Reservations: []config.Reservation{
			{MAC: "02:00:00:00:00:01", IP: "10.0.0.1", Hostname: "printer"},
		}}},
		ReservationShelf: []config.Reservation{{MAC: "02:00:00:00:00:02", IP: "10.0.0.2", Names: []string{"camera"}}},
	}
}

func TestNameUse(t *testing.T) {
	c := clashCluster()
	const other = "02:00:00:00:00:09"
	for _, n := range []string{"printer", "PRINTER.example.lan.", "gateway", "camera"} {
		if name, by := configNameUse(c, other, newNames(c, other, []string{n})); name == "" || by == "" {
			t.Errorf("%s is in use", n)
		}
	}
	if name, _ := configNameUse(c, other, newNames(c, other, []string{"free"})); name != "" {
		t.Errorf("free is not in use, got %s", name)
	}
	if fresh := newNames(c, "02:00:00:00:00:01", []string{"printer.example.lan"}); len(fresh) != 0 {
		t.Errorf("a device keeps its own name: %v", fresh)
	}
}

func TestRefuseTakenNamesAsksTheStore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := `{"total":0,"items":[]}`
		if strings.HasSuffix(r.URL.Path, "/hosts") {
			body = `{"total":1,"items":[{"label":"nas","domains":["example.lan"]}]}`
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	nodes := []NodeConfig{{Name: "core", Addr: strings.TrimPrefix(srv.URL, "http://")}}
	used, err := storeNameUse(nodes, "example.lan", "nas.example.lan")
	if err != nil || !used {
		t.Fatalf("used=%v err=%v", used, err)
	}
	if used, err = storeNameUse(nodes, "example.lan", "free.example.lan"); err != nil || used {
		t.Fatalf("used=%v err=%v", used, err)
	}
}

func TestMatchAndCopyNames(t *testing.T) {
	used := map[string]string{"printer-07.lan": "a", "printer-08.lan": "b", "scanner.lan": "c"}
	items, total := matchNames(used, "printer")
	if total != 2 || items[0].Name != "printer-07.lan" || items[0].Copy != "printer-09.lan" {
		t.Fatalf("total=%d items=%+v", total, items)
	}
	if got := copyName("scanner.lan", used, map[string]string{}); got != "scanner.lan" {
		t.Fatalf("a name without a number is copied as it is, got %s", got)
	}
}

func TestStoreNameUseWithoutAStore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>start page</html>"))
	}))
	defer srv.Close()
	used, err := storeNameUse([]NodeConfig{{Name: "core", Addr: strings.TrimPrefix(srv.URL, "http://")}}, "example.lan", "nas.example.lan")
	if err != nil || used {
		t.Fatalf("a daemon without the store has no records there: used=%v err=%v", used, err)
	}
}
