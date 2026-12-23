// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
	"dnshived/internal/dnscentralrender"
	"dnshived/internal/dnsrelayrender"
)

func TestFileTable_FollowsTheConfiguration(t *testing.T) {
	t.Cleanup(func() { dnsrelayrender.SetTableFiles("") })
	f := &fileTable{path: filepath.Join(t.TempDir(), fileTableName), chown: func(string) error { return nil }, files: true}
	load := func() (*dnsanswer.Table, os.FileInfo) {
		t.Helper()
		b, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		tb, _, err := dnsanswer.DecodeTable(b)
		if err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(f.path)
		if err != nil {
			t.Fatal(err)
		}
		return tb, st
	}
	cluster := func(ip string) *config.Cluster {
		return &config.Cluster{GlobalDNSRecords: []config.DNSRecord{{Name: "a.lan.", Type: "A", Value: ip}, {Name: "broken.lan.", Type: "A", Value: "no"}}}
	}
	f.update(cluster("192.0.2.1"), nil)
	first, st1 := load()
	if first.Records() != 2 || st1.Mode().Perm() != 0o644 {
		t.Fatalf("records %d mode %v, want the address and its reverse, 0644", first.Records(), st1.Mode())
	}
	f.update(cluster("192.0.2.1"), nil)
	if _, st2 := load(); !os.SameFile(st1, st2) {
		t.Fatal("an unchanged table must not be written again")
	}
	f.update(cluster("192.0.2.2"), nil)
	if second, _ := load(); second.Digest() == first.Digest() {
		t.Fatal("a changed record is not published")
	}
	logging := cluster("192.0.2.2")
	logging.CoreDNSQueryLogging = true
	f.update(logging, nil)
	if tb, _ := load(); tb.Records() != 0 {
		t.Fatal("with query logging on every query must reach dnsmasq")
	}
}

func TestFileTable_LeaseNamesAndDirectForwarding(t *testing.T) {
	defer dnsrelayrender.SetDirectUpstreams(nil)
	f := &fileTable{path: filepath.Join(t.TempDir(), fileTableName), chown: func(string) error { return nil }, files: true, direct: true}
	cfg := func(records []config.DNSRecord, servers ...string) *config.Cluster {
		return &config.Cluster{
			GlobalDNSRecords: records,
			ScopeDefaults:    &config.ScopeDefaults{Upstream: servers},
			Scopes:           map[string]config.ScopeConfig{"s": {Parent: "eth0", VLANID: 10}},
		}
	}
	upstreams := func(c *config.Cluster) string {
		t.Helper()
		r, err := dnsrelayrender.RenderRelayConfig(*c)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(r.Upstreams, ",")
	}
	leases := &[]config.DNSRecord{{Name: "printer", Type: "A", Value: "192.0.2.77"}}
	good := cfg(nil, "9.9.9.9", "1.1.1.1#53")

	f.update(good, nil)
	if got := upstreams(good); got == "9.9.9.9,1.1.1.1#53" {
		t.Fatal("without the client names dnsmasq is still needed")
	}
	f.update(good, leases)
	b, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	tb, _, err := dnsanswer.DecodeTable(b)
	if err != nil || tb.Records() != 2 {
		t.Fatalf("want the client name and its reverse: %v, %d records", err, tb.Records())
	}
	if got := upstreams(good); got != "9.9.9.9,1.1.1.1#53" {
		t.Fatalf("upstreams %q", got)
	}
	for name, c := range map[string]*config.Cluster{
		"unanswerable record": cfg([]config.DNSRecord{{Name: "broken.lan.", Type: "A", Value: "no"}}, "9.9.9.9"),
		"not an address":      cfg(nil, "resolver.example"),
		"no server":           cfg(nil),
	} {
		f.update(good, leases)
		f.update(c, leases)
		if got := upstreams(c); got != dnscentralrender.DefaultAddress {
			t.Errorf("%s: upstreams %q, want dnsmasq", name, got)
		}
	}
	// Without dnsmasq one unusable server is left out; the others still get the queries.
	for name, tc := range map[string]struct {
		servers []string
		want    string
	}{
		"one bad": {[]string{"resolver.example", "9.9.9.9"}, "9.9.9.9"},
		"all bad": {[]string{"resolver.example"}, ""},
	} {
		own := cfg(nil, tc.servers...)
		own.OwnServers = true
		f.update(own, leases)
		if got := upstreams(own); got != tc.want {
			t.Errorf("own servers, %s: upstreams %q, want %q", name, got, tc.want)
		}
		if _, why := directServers(own); why == "" {
			t.Errorf("own servers, %s: saving must still be refused", name)
		}
	}
	logging := cfg(nil, "9.9.9.9")
	logging.CoreDNSQueryLogging = true
	f.update(logging, leases)
	if got := upstreams(logging); got != dnscentralrender.DefaultAddress {
		t.Errorf("query logging: upstreams %q", got)
	}
}

func TestFileTable_WithoutDnsmasq(t *testing.T) {
	t.Cleanup(func() { dnsrelayrender.SetDirectUpstreams(nil); dnsrelayrender.SetTableFiles("") })
	f := &fileTable{path: filepath.Join(t.TempDir(), fileTableName), chown: func(string) error { return nil }}
	cfg := &config.Cluster{
		OwnServers:          true,
		CoreDNSQueryLogging: true,
		GlobalDNSRecords:    []config.DNSRecord{{Name: "a.lan.", Type: "A", Value: "192.0.2.1"}, {Name: "broken.lan.", Type: "A", Value: "no"}},
		ScopeDefaults:       &config.ScopeDefaults{Upstream: []string{"2620:fe::fe", "9.9.9.9#5353", "/corp/10.0.0.1"}},
		Scopes:              map[string]config.ScopeConfig{"s": {Parent: "eth0", VLANID: 10, NodeIP: "192.0.2.5/24"}},
	}
	f.update(cfg, nil)
	r, err := dnsrelayrender.RenderRelayConfig(*cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.Upstreams, ",") != "2620:fe::fe,9.9.9.9#5353,/corp/10.0.0.1" || !r.QueryLog || strings.Join(r.LocalReverse, ",") != "192.0.2.0/24" {
		t.Fatalf("relay config %+v", r)
	}
	if dnsrelayrender.TableFile() != f.path {
		t.Fatal("the relay is not told about the table")
	}
	read := func() int {
		b, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		tb, _, err := dnsanswer.DecodeTable(b)
		if err != nil {
			t.Fatal(err)
		}
		return tb.Records()
	}
	if got := read(); got != 2 {
		t.Fatalf("%d records; a broken record or query logging must not empty the table", got)
	}
	none := &config.Cluster{OwnServers: true, Scopes: cfg.Scopes}
	f.update(none, nil)
	if r, err = dnsrelayrender.RenderRelayConfig(*none); err != nil || len(r.Upstreams) != 0 {
		t.Fatalf("no servers configured: upstreams %v, %v", r.Upstreams, err)
	}
	back := &config.Cluster{Scopes: cfg.Scopes}
	f.update(back, nil)
	if r, err = dnsrelayrender.RenderRelayConfig(*back); err != nil || strings.Join(r.Upstreams, ",") != dnscentralrender.DefaultAddress || dnsrelayrender.TableFile() != "" {
		t.Fatalf("switched off again: upstreams %v table %q %v", r.Upstreams, dnsrelayrender.TableFile(), err)
	}
	if got := read(); got != 0 {
		t.Fatalf("%d records left in a table nobody updates any more", got)
	}
}

// With the DNS store on but not cut over, the records are still the configuration's.
func TestFileTable_StoreBeforeCutover(t *testing.T) {
	t.Cleanup(func() { dnsrelayrender.SetDirectUpstreams(nil); dnsrelayrender.SetTableFiles("") })
	dir := t.TempDir()
	authoritative := false
	f := &fileTable{path: filepath.Join(dir, fileTableName), storePath: filepath.Join(dir, "dnstable.bin"),
		chown: func(string) error { return nil }, cutover: func() (bool, bool) { return authoritative, true }}
	cfg := &config.Cluster{OwnServers: true, GlobalDNSRecords: []config.DNSRecord{{Name: "a.lan.", Type: "A", Value: "192.0.2.1"}}}
	f.update(cfg, nil)
	if dnsrelayrender.TableFile() != f.path {
		t.Fatalf("table %q", dnsrelayrender.TableFile())
	}
	if _, err := os.Stat(f.path); err != nil {
		t.Fatal(err)
	}
	authoritative = true
	f.update(cfg, nil)
	if dnsrelayrender.TableFile() != f.storePath {
		t.Fatalf("after the cutover the store's table: %q", dnsrelayrender.TableFile())
	}
	authoritative = false
	without := &config.Cluster{}
	f.update(without, nil)
	if dnsrelayrender.TableFile() != f.storePath {
		t.Fatalf("with dnsmasq behind it nothing changes: %q", dnsrelayrender.TableFile())
	}
}

func TestFileTable_ReservationNamesUnderTheLocalDomain(t *testing.T) {
	t.Cleanup(func() { dnsrelayrender.SetTableFiles(""); dnsrelayrender.SetDirectUpstreams(nil) })
	f := &fileTable{path: filepath.Join(t.TempDir(), fileTableName), chown: func(string) error { return nil }}
	f.update(&config.Cluster{
		OwnServers:   true,
		LocalDomains: []config.LocalDomain{{Name: "demo.lan"}},
		Scopes: map[string]config.ScopeConfig{"s": {Reservations: []config.Reservation{
			{MAC: "02:00:00:00:00:01", IP: "192.0.2.50", Hostname: "printer"},
		}}},
	}, nil)
	b, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	tb, _, err := dnsanswer.DecodeTable(b)
	if err != nil {
		t.Fatal(err)
	}
	if tb.Names() != 3 || tb.Records() != 3 {
		t.Fatalf("names %d records %d, want printer, printer.demo.lan and one reverse record", tb.Names(), tb.Records())
	}
}
