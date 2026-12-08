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
	f := &fileTable{path: filepath.Join(t.TempDir(), fileTableName), chown: func(string) error { return nil }}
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
	if first.Records() != 2 || st1.Mode().Perm() != 0o640 {
		t.Fatalf("records %d mode %v, want the address and its reverse, 0640", first.Records(), st1.Mode())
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
	f := &fileTable{path: filepath.Join(t.TempDir(), fileTableName), chown: func(string) error { return nil }, direct: true}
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
	if got := upstreams(good); got == "9.9.9.9,1.1.1.1" {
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
	if got := upstreams(good); got != "9.9.9.9,1.1.1.1" {
		t.Fatalf("upstreams %q", got)
	}
	for name, c := range map[string]*config.Cluster{
		"unanswerable record": cfg([]config.DNSRecord{{Name: "broken.lan.", Type: "A", Value: "no"}}, "9.9.9.9"),
		"ipv6 server":         cfg(nil, "9.9.9.9", "2620:fe::fe"),
		"other port":          cfg(nil, "9.9.9.9#5353"),
		"per domain server":   cfg(nil, "/corp/10.0.0.1"),
		"no server":           cfg(nil),
	} {
		f.update(good, leases)
		f.update(c, leases)
		if got := upstreams(c); got != dnscentralrender.DefaultAddress {
			t.Errorf("%s: upstreams %q, want dnsmasq", name, got)
		}
	}
	logging := cfg(nil, "9.9.9.9")
	logging.CoreDNSQueryLogging = true
	f.update(logging, leases)
	if got := upstreams(logging); got != dnscentralrender.DefaultAddress {
		t.Errorf("query logging: upstreams %q", got)
	}
}
