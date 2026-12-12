// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

func TestActiveStoreLeases(t *testing.T) {
	l := newTestLeaseRuntime(t)
	now := time.Now()
	mk := func(ip byte, state dhcpserver.LeaseState, expiry int64) dnsstore.Op {
		le := dhcpserver.Lease{Scope: "office", IP: [4]byte{10, 0, 10, ip}, ClientKey: string([]byte{1, 2, 0, 0, 0, 0, ip}),
			HWAddr: []byte{2, 0, 0, 0, 0, ip}, Hostname: "h", Start: now.UnixMilli(), Expiry: expiry, State: state}
		return dnsstore.Op{Kind: dnsstore.OpPut, Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(le.Scope, le.IP), Body: le.Encode()}
	}
	if _, err := l.store.Commit(dnsstore.Batch{Ops: []dnsstore.Op{
		mk(100, dhcpserver.StateActive, now.Add(time.Hour).UnixMilli()),
		mk(101, dhcpserver.StateActive, now.Add(-time.Minute).UnixMilli()),
		mk(102, dhcpserver.StateReleased, now.Add(time.Hour).UnixMilli()),
		mk(103, dhcpserver.StateActive, dhcpserver.NeverExpires),
	}}); err != nil {
		t.Fatal(err)
	}
	got := activeStoreLeases(l.store.View(), now)
	if len(got) != 2 {
		t.Fatalf("only held leases: %+v", got)
	}
	for _, e := range got {
		switch e.IP {
		case "10.0.10.100":
			if e.MAC != "02:00:00:00:00:64" || e.ExpiresAt != now.Add(time.Hour).UnixMilli()/1000 || e.Hostname != "h" {
				t.Fatalf("%+v", e)
			}
		case "10.0.10.103":
			if e.ExpiresAt != 0 {
				t.Fatalf("an infinite lease has expiry 0 like dnsmasq's: %+v", e)
			}
		default:
			t.Fatalf("unexpected %+v", e)
		}
	}
}

func BenchmarkActiveStoreLeases_10k(b *testing.B) {
	st, err := dnsstore.Open(b.TempDir(), dnsstore.Options{Keys: dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: []byte("bench-key-0123456789-0123456789ab")}}, Create: true})
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	var ops []dnsstore.Op
	for i := range 10000 {
		ip := [4]byte{10, 0, byte(i >> 8), byte(i)}
		le := dhcpserver.Lease{Scope: "office", IP: ip, ClientKey: string(ip[:]), HWAddr: []byte{2, 0, 0, 0, byte(i >> 8), byte(i)},
			Hostname: "host", Start: now.UnixMilli(), Expiry: now.Add(time.Hour).UnixMilli(), State: dhcpserver.StateActive}
		ops = append(ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(le.Scope, le.IP), Body: le.Encode()})
	}
	if _, err := st.Commit(dnsstore.Batch{Ops: ops}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if got := activeStoreLeases(st.View(), now); len(got) != 10000 {
			b.Fatal(len(got))
		}
	}
}
