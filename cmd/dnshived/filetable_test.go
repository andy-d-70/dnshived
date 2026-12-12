// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"path/filepath"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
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
	f.update(cluster("192.0.2.1"))
	first, st1 := load()
	if first.Records() != 2 || st1.Mode().Perm() != 0o640 {
		t.Fatalf("records %d mode %v, want the address and its reverse, 0640", first.Records(), st1.Mode())
	}
	f.update(cluster("192.0.2.1"))
	if _, st2 := load(); !os.SameFile(st1, st2) {
		t.Fatal("an unchanged table must not be written again")
	}
	f.update(cluster("192.0.2.2"))
	if second, _ := load(); second.Digest() == first.Digest() {
		t.Fatal("a changed record is not published")
	}
	logging := cluster("192.0.2.2")
	logging.CoreDNSQueryLogging = true
	f.update(logging)
	if tb, _ := load(); tb.Records() != 0 {
		t.Fatal("with query logging on every query must reach dnsmasq")
	}
}
