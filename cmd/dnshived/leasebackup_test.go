// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs/faultfs"
	"dnshived/internal/leasesync"
)

func TestBackupLeases_StoreRowsAndDnsmasqTables(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	st, err := dnsstore.Open("/leases", dnsstore.Options{FS: faultfs.New(1), Keys: dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: []byte("lease-backup-test-key-0123456789")}}, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	put := func(ip byte, state dhcpserver.LeaseState, expiry time.Time) dnsstore.Op {
		l := dhcpserver.Lease{Scope: "office", IP: [4]byte{10, 0, 10, ip}, ClientKey: "\xff\x01", HWAddr: []byte{0, 0, 0, 0, 0, ip},
			Hostname: "laptop", State: state, Expiry: expiry.UnixMilli(), LeaseSecs: 3600}
		return dnsstore.Op{Kind: dnsstore.OpPut, Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(l.Scope, l.IP), Body: l.Encode()}
	}
	if _, err := st.Commit(dnsstore.Batch{Ops: []dnsstore.Op{
		put(100, dhcpserver.StateActive, now.Add(time.Hour)),
		put(101, dhcpserver.StateReleased, now.Add(time.Hour)),
		put(102, dhcpserver.StateActive, now.Add(-time.Hour)),
	}}); err != nil {
		t.Fatal(err)
	}
	got := backupLeases(st.View(), []leasesync.SyncedLease{{MAC: "00:00:00:00:00:64", IP: "10.0.10.100"}, {MAC: "00:00:00:00:00:63", IP: "10.0.10.99"}}, now)
	if len(got) != 2 {
		t.Fatalf("want the held store lease and the dnsmasq one: %+v", got)
	}
	if e := got[0]; e.Scope != "office" || e.IP != "10.0.10.100" || e.ClientID != "ff01" || e.MAC != "00:00:00:00:00:64" || e.ExpiresAt != now.Add(time.Hour).Unix() || e.LeaseSecs != 3600 {
		t.Fatalf("store lease %+v", e)
	}
	if got[1].IP != "10.0.10.99" {
		t.Fatalf("dnsmasq lease %+v", got[1])
	}
}
