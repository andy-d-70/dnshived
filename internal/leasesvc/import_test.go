// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package leasesvc

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"dnshived/internal/dhcplease"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs/faultfs"
)

var office = []ImportScope{{Name: "office", Subnet: netip.MustParsePrefix("10.0.10.0/24"), Lease: time.Hour}}

func dnsmasqLease(mac, ip string, expiry time.Time) dhcplease.Lease {
	return dhcplease.Lease{MAC: mac, IP: ip, Expiry: expiry, Hostname: "laptop"}
}

// importPass runs one import against st through the gate and returns the stats.
func importPass(t *testing.T, st *dnsstore.Store, leases []dhcplease.Lease, now time.Time) ImportStats {
	t.Helper()
	writes, stats := ImportWrites(st.View(), leases, office, now)
	commit(t, st, Gate(st.View(), writes, now.UnixMilli()))
	return stats
}

func leaseAt(t *testing.T, st *dnsstore.Store, ip byte) dhcpserver.Lease {
	t.Helper()
	b, _, ok := st.View().Get(dhcpserver.RowLease, dhcpserver.LeaseRowID("office", [4]byte{10, 0, 10, ip}))
	if !ok {
		t.Fatalf("no lease for .%d", ip)
	}
	l, err := dhcpserver.DecodeLease(b)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestImport_NewAndRepeat(t *testing.T) {
	st := openStore(t)
	exp := t0.Add(30 * time.Minute)
	leases := []dhcplease.Lease{
		dnsmasqLease("00:00:00:00:00:0a", "10.0.10.100", exp),
		{MAC: "00:00:00:00:00:0b", IP: "10.0.10.101", NeverExpires: true, ClientID: "01:00:00:00:00:00:0b"},
	}
	if s := importPass(t, st, leases, t0); s.New != 2 {
		t.Fatalf("%+v", s)
	}
	a := leaseAt(t, st, 100)
	if a.ClientKey != "\x01\x00\x00\x00\x00\x00\x0a" || a.Hostname != "laptop" || a.Expiry != exp.UnixMilli() || a.Start != exp.Add(-time.Hour).UnixMilli() {
		t.Fatalf("imported %+v", a)
	}
	if b := leaseAt(t, st, 101); b.Expiry != dhcpserver.NeverExpires || b.LeaseSecs != ^uint32(0) {
		t.Fatalf("an infinite dnsmasq lease stays infinite: %+v", b)
	}
	rev := st.View().Rev()
	if s := importPass(t, st, leases, t0.Add(time.Minute)); s.Writes() || st.View().Rev() != rev {
		t.Fatalf("a repeat pass writes nothing: %+v", s)
	}
}

func TestImport_NeverShortensOurRenewal(t *testing.T) {
	st := openStore(t)
	ours := lease("\x01\x00\x00\x00\x00\x00\x0a", 100, dhcpserver.StateActive, t0.Add(2*time.Hour))
	commit(t, st, Gate(st.View(), []dhcpserver.OutboxOp{write(ours, 0)}, t0.UnixMilli()))
	if s := importPass(t, st, []dhcplease.Lease{dnsmasqLease("00:00:00:00:00:0a", "10.0.10.100", t0.Add(time.Hour))}, t0); s.Current != 1 || s.Writes() {
		t.Fatalf("%+v", s)
	}
	if s := importPass(t, st, []dhcplease.Lease{dnsmasqLease("00:00:00:00:00:0a", "10.0.10.100", t0.Add(3*time.Hour))}, t0); s.Extended != 1 {
		t.Fatalf("%+v", s)
	}
	if l := leaseAt(t, st, 100); l.Expiry != t0.Add(3*time.Hour).UnixMilli() || l.Start != ours.Start {
		t.Fatalf("a longer dnsmasq lease extends and keeps the start: %+v", l)
	}
}

func TestImport_OtherClientActiveIsConflict(t *testing.T) {
	st := openStore(t)
	ours := lease("other", 100, dhcpserver.StateActive, t0.Add(time.Hour))
	commit(t, st, Gate(st.View(), []dhcpserver.OutboxOp{write(ours, 0)}, t0.UnixMilli()))
	leases := []dhcplease.Lease{dnsmasqLease("00:00:00:00:00:0a", "10.0.10.100", t0.Add(time.Hour))}
	if s := importPass(t, st, leases, t0); s.Conflicts != 1 {
		t.Fatalf("%+v", s)
	}
	if l := leaseAt(t, st, 100); l.ClientKey != "other" {
		t.Fatal("the active lease stays (first wins)")
	}
	n := 0
	st.View().Range(dhcpserver.RowConflict, func(dnsstore.ID, uint64, []byte) bool { n++; return true })
	if n != 1 {
		t.Fatalf("the dnsmasq lease is kept as one conflict row, got %d", n)
	}
	if s := importPass(t, st, leases, t0.Add(time.Minute)); s.Writes() {
		t.Fatalf("a repeat pass adds no second conflict: %+v", s)
	}
}

func TestImport_ExpiredOtherClientGoesToHistory(t *testing.T) {
	st := openStore(t)
	old := lease("other", 100, dhcpserver.StateActive, t0.Add(-time.Minute))
	commit(t, st, Gate(st.View(), []dhcpserver.OutboxOp{write(old, 0)}, t0.Add(-time.Hour).UnixMilli()))
	if s := importPass(t, st, []dhcplease.Lease{dnsmasqLease("00:00:00:00:00:0a", "10.0.10.100", t0.Add(time.Hour))}, t0); s.Replaced != 1 {
		t.Fatalf("%+v", s)
	}
	if l := leaseAt(t, st, 100); l.ClientKey == "other" {
		t.Fatal("dnsmasq's newer lease takes an expired address")
	}
	var hist []dhcpserver.Lease
	st.View().Range(dhcpserver.RowHistory, func(_ dnsstore.ID, _ uint64, b []byte) bool {
		l, _ := dhcpserver.DecodeLease(b)
		hist = append(hist, l)
		return true
	})
	if len(hist) != 1 || hist[0].ClientKey != "other" || hist[0].EndReason != dhcpserver.EndReused {
		t.Fatalf("the replaced lease is kept in the history: %+v", hist)
	}
}

func TestImport_Skips(t *testing.T) {
	st := openStore(t)
	scopes := append([]ImportScope{{Name: "wide", Subnet: netip.MustParsePrefix("10.0.0.0/16")}}, office...)
	leases := []dhcplease.Lease{
		dnsmasqLease("00:00:00:00:00:0a", "10.0.10.100", t0.Add(-time.Second)),
		dnsmasqLease("00:00:00:00:00:0a", "10.9.9.9", t0.Add(time.Hour)),
		dnsmasqLease("6-00:00:00:00:00:0a", "10.0.10.102", t0.Add(time.Hour)),
		dnsmasqLease("00:00:00:00:00:0c", "10.0.10.103", t0.Add(time.Hour)),
	}
	writes, s := ImportWrites(st.View(), leases, office, t0)
	if s.Expired != 1 || s.NoScope != 1 || s.Unsupported != 1 || s.New != 1 || len(writes) != 1 {
		t.Fatalf("%+v", s)
	}
	if _, s := ImportWrites(st.View(), leases[3:], scopes, t0); s.NoScope != 1 || s.New != 0 {
		t.Fatalf("an address in two scopes is not guessed: %+v", s)
	}
}

func TestImport_ClientKeepsAddressOnOurServer(t *testing.T) {
	c := &cluster{t: t, st: openStore(t), have: map[*dhcpserver.Server]uint64{}, acked: map[*dhcpserver.Server][2][]dnsstore.ID{}}
	now := time.Now()
	writes, _ := ImportWrites(c.st.View(), []dhcplease.Lease{dnsmasqLease("00:00:00:00:00:0a", "10.0.10.100", now.Add(time.Hour))}, office, now)
	commit(t, c.st, Gate(c.st.View(), writes, now.UnixMilli()))
	core := coreServer(t, 41)
	c.settle(core)
	if off := ask(t, core, dhcpserver.Discover, 0xb, map[uint8][]byte{50: {10, 0, 10, 100}}); off == nil || off.YIAddr == [4]byte{10, 0, 10, 100} {
		t.Fatal("an address dnsmasq leased is not offered to another client")
	}
	if renew := ask(t, core, dhcpserver.Request, 0xa, map[uint8][]byte{50: {10, 0, 10, 100}}); renew == nil || renew.MessageType() != dhcpserver.Ack {
		t.Fatal("the client keeps its dnsmasq address on our server")
	}
}

func BenchmarkImportWrites_10kCurrent(b *testing.B) {
	st, err := dnsstore.Open("/leases", dnsstore.Options{FS: faultfs.New(1), Keys: keys, Create: true})
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	scopes := []ImportScope{{Name: "office", Subnet: netip.MustParsePrefix("10.0.0.0/16"), Lease: time.Hour}}
	var leases []dhcplease.Lease
	for i := range 10000 {
		mac := fmt.Sprintf("02:00:00:00:%02x:%02x", i>>8, i&0xff)
		leases = append(leases, dhcplease.Lease{MAC: mac, IP: fmt.Sprintf("10.0.%d.%d", i>>8, i&0xff+1), Expiry: t0.Add(time.Hour)})
	}
	writes, _ := ImportWrites(st.View(), leases, scopes, t0)
	if _, err := st.Commit(dnsstore.Batch{Ops: Gate(st.View(), writes, t0.UnixMilli()).Ops}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if w, _ := ImportWrites(st.View(), leases, scopes, t0); len(w) != 0 {
			b.Fatal("repeat pass wrote")
		}
	}
}
