// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

func TestMovedLeasesReleasesTheOlderReservedLease(t *testing.T) {
	st, err := dnsstore.Open(t.TempDir(), dnsstore.Options{Keys: dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: []byte("move-test-key-0123456789-0123456")}}, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ms := time.Now().UnixMilli()
	mac := []byte{2, 0, 0, 0, 0, 1}
	put := func(scope string, ip [4]byte, acked int64) {
		l := dhcpserver.Lease{Scope: scope, IP: ip, ClientKey: "c", HWAddr: mac, Start: acked, Expiry: acked + 3600_000, State: dhcpserver.StateActive, LeaseSecs: 3600}
		if _, err := st.Commit(dnsstore.Batch{TimeMs: acked, Ops: []dnsstore.Op{{Kind: dnsstore.OpPut, Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(scope, ip), Body: l.Encode()}}}); err != nil {
			t.Fatal(err)
		}
	}
	put("a", [4]byte{10, 0, 1, 5}, ms-60_000)
	put("b", [4]byte{10, 0, 2, 5}, ms-1_000)
	res := func(ip string) config.ScopeConfig {
		return config.ScopeConfig{Reservations: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: ip}}}
	}
	cfg := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": res("10.0.1.5"), "b": res("10.0.2.5")}}
	writes := movedLeases(cfg, st.View(), ms)
	if len(writes) != 1 || writes[0].ID != dhcpserver.LeaseRowID("a", [4]byte{10, 0, 1, 5}) || writes[0].Base == 0 {
		t.Fatalf("want the lease of a released, based on its row: %+v", writes)
	}
	l, err := dhcpserver.DecodeLease(writes[0].Body)
	if err != nil || l.State != dhcpserver.StateReleased {
		t.Fatalf("got %+v, %v", l, err)
	}
	delete(cfg.Scopes, "b")
	if writes := movedLeases(cfg, st.View(), ms); len(writes) != 0 {
		t.Fatalf("a device reserved in one scope keeps its lease: %+v", writes)
	}
}
