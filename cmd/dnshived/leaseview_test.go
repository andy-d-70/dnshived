// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcpcentralrender"
	"dnshived/internal/dhcplease"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

func storeLease(ip byte, key string, expiry int64) dnsstore.Op {
	le := dhcpserver.Lease{Scope: "office", IP: [4]byte{10, 0, 10, ip}, ClientKey: key, HWAddr: []byte{2, 0, 0, 0, 0, ip},
		Hostname: "h", Start: time.Now().UnixMilli(), Expiry: expiry, State: dhcpserver.StateActive}
	return dnsstore.Op{Kind: dnsstore.OpPut, Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(le.Scope, le.IP), Body: le.Encode()}
}

func TestAsDnsmasqLease(t *testing.T) {
	mac := []byte{2, 0, 0, 0, 0, 5}
	plain := asDnsmasqLease(dhcpserver.Lease{IP: [4]byte{10, 0, 10, 5}, HWAddr: mac, ClientKey: string(append([]byte{1}, mac...)), Expiry: dhcpserver.NeverExpires})
	if plain.ClientID != "" || !plain.NeverExpires || plain.MAC != "02:00:00:00:00:05" || plain.IP != "10.0.10.5" {
		t.Fatalf("%+v", plain)
	}
	withID := asDnsmasqLease(dhcpserver.Lease{HWAddr: mac, ClientKey: "\xff\x01\x02", Expiry: 1_700_000_000_000})
	if withID.ClientID != "ff:01:02" || withID.NeverExpires || withID.Expiry.Unix() != 1_700_000_000 {
		t.Fatalf("%+v", withID)
	}
}

func TestMergeLeaseLists(t *testing.T) {
	now := time.Now()
	file := []dhcplease.Lease{
		{MAC: "a", IP: "10.0.10.1", Expiry: now.Add(time.Hour)},
		{MAC: "b", IP: "10.0.10.2", Expiry: now.Add(3 * time.Hour)},
		{MAC: "c", IP: "10.0.10.3", Expiry: now.Add(time.Hour)},
	}
	store := []dhcplease.Lease{
		{MAC: "a2", IP: "10.0.10.1", Expiry: now.Add(2 * time.Hour)},
		{MAC: "b2", IP: "10.0.10.2", Expiry: now.Add(time.Hour)},
		{MAC: "d", IP: "10.0.10.4", NeverExpires: true},
	}
	got := map[string]string{}
	for _, l := range mergeLeaseLists(file, store) {
		if _, dup := got[l.IP]; dup {
			t.Fatalf("address %s twice", l.IP)
		}
		got[l.IP] = l.MAC
	}
	if got["10.0.10.1"] != "a2" || got["10.0.10.2"] != "b" || got["10.0.10.3"] != "c" || got["10.0.10.4"] != "d" {
		t.Fatalf("one lease per address, the longer wins: %v", got)
	}
	if n := len(mergeLeaseLists(file, nil)); n != 3 {
		t.Fatal(n)
	}
}

func TestCurrentLeasesAndRelease(t *testing.T) {
	l := newTestLeaseRuntime(t)
	old := leaseStore.Load()
	leaseStore.Store(l)
	t.Cleanup(func() { leaseStore.Store(old) })
	now := time.Now()
	if _, err := l.store.Commit(dnsstore.Batch{Ops: []dnsstore.Op{storeLease(100, "\x01\x02\x00\x00\x00\x00\x64", now.Add(time.Hour).UnixMilli())}}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Cluster{DataDir: t.TempDir()}
	line := fmt.Sprintf("%d 02:00:00:00:00:65 10.0.10.101 phone *\n", now.Add(time.Hour).Unix())
	if err := os.WriteFile(filepath.Join(cfg.DataDir, dhcpcentralrender.CoreDHCPLeaseFileName), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := currentLeases(cfg, now)
	if err != nil || len(all) != 2 {
		t.Fatalf("dnsmasq's and the store's leases: %+v %v", all, err)
	}
	if ok, err := l.releaseStoreLease("office", "02:00:00:00:00:99", "10.0.10.100", now); ok || err != nil {
		t.Fatalf("another MAC cannot release the lease: %v %v", ok, err)
	}
	if ok, err := l.releaseStoreLease("office", "02:00:00:00:00:64", "10.0.10.100", now); !ok || err != nil {
		t.Fatalf("release: %v %v", ok, err)
	}
	body, _, _ := l.store.View().Get(dhcpserver.RowLease, dhcpserver.LeaseRowID("office", [4]byte{10, 0, 10, 100}))
	le, _ := dhcpserver.DecodeLease(body)
	if le.State != dhcpserver.StateReleased || le.Hostname != "h" {
		t.Fatalf("released, row content kept: %+v", le)
	}
	all, _ = currentLeases(cfg, now.Add(time.Second))
	if len(all) != 1 || all[0].IP != "10.0.10.101" {
		t.Fatalf("a released lease leaves the list: %+v", all)
	}
	if ok, _ := l.releaseStoreLease("office", "02:00:00:00:00:64", "10.0.10.100", now); ok {
		t.Fatal("a released lease is not released twice")
	}
}

func TestHeldLeasesCache(t *testing.T) {
	l := newTestLeaseRuntime(t)
	now := time.Now()
	if got := l.heldLeases(now); len(got) != 0 {
		t.Fatal(got)
	}
	if _, err := l.store.Commit(dnsstore.Batch{Ops: []dnsstore.Op{storeLease(100, "k", now.Add(time.Hour).UnixMilli())}}); err != nil {
		t.Fatal(err)
	}
	if got := l.heldLeases(now); len(got) != 1 {
		t.Fatalf("a new store revision is seen at once: %v", got)
	}
	if got := l.heldLeases(now.Add(2 * time.Hour)); len(got) != 0 {
		t.Fatalf("after a minute expiries are applied: %v", got)
	}
}
