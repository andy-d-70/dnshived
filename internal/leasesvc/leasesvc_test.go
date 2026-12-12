// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package leasesvc

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs/faultfs"
)

var (
	t0   = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	keys = dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: []byte("lease-service-test-key-0123456789")}}
)

func openStore(t *testing.T) *dnsstore.Store {
	t.Helper()
	st, err := dnsstore.Open("/leases", dnsstore.Options{FS: faultfs.New(1), Keys: keys, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func lease(client string, ip byte, state dhcpserver.LeaseState, expiry time.Time) dhcpserver.Lease {
	return dhcpserver.Lease{Scope: "office", IP: [4]byte{10, 0, 10, ip}, ClientKey: client, State: state,
		Start: t0.UnixMilli(), Expiry: expiry.UnixMilli(), LeaseSecs: 3600}
}

func write(l dhcpserver.Lease, base uint64) dhcpserver.OutboxOp {
	return dhcpserver.OutboxOp{Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(l.Scope, l.IP), Body: l.Encode(), Base: base}
}

func commit(t *testing.T, st *dnsstore.Store, o Outcome) uint64 {
	t.Helper()
	if len(o.Ops) == 0 {
		return st.View().Rev()
	}
	rev, err := st.Commit(dnsstore.Batch{Ops: o.Ops})
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

func TestGate(t *testing.T) {
	st := openStore(t)
	now := t0.UnixMilli()
	a := lease("A", 100, dhcpserver.StateActive, t0.Add(time.Hour))
	o := Gate(st.View(), []dhcpserver.OutboxOp{write(a, 0)}, now)
	if len(o.Accepted) != 1 || len(o.Conflicts) != 0 {
		t.Fatalf("a new row is accepted: %+v", o)
	}
	rev := commit(t, st, o)

	tests := []struct {
		name     string
		w        dhcpserver.OutboxOp
		accepted bool
	}{
		{name: "same client renews with an old base", w: write(lease("A", 100, dhcpserver.StateActive, t0.Add(2*time.Hour)), 0), accepted: true},
		{name: "another client based on the current revision", w: write(lease("B", 100, dhcpserver.StateActive, t0.Add(time.Hour)), rev), accepted: true},
		{name: "another client with a stale base over an active lease", w: write(lease("B", 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0), accepted: false},
		{name: "id does not match the address", w: func() dhcpserver.OutboxOp {
			w := write(lease("A", 100, dhcpserver.StateActive, t0.Add(time.Hour)), rev)
			w.ID = dhcpserver.LeaseRowID("office", [4]byte{10, 0, 10, 101})
			return w
		}(), accepted: false},
		{name: "unreadable body", w: dhcpserver.OutboxOp{Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(a.Scope, a.IP), Body: []byte{1, 99}}, accepted: false},
		{name: "unknown row type", w: dhcpserver.OutboxOp{Type: 9, ID: dhcpserver.LeaseRowID("office", a.IP), Body: a.Encode()}, accepted: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := Gate(st.View(), []dhcpserver.OutboxOp{tt.w}, now)
			if got := slices.Contains(o.Accepted, tt.w.ID); got != tt.accepted {
				t.Fatalf("accepted %v, want %v (%+v)", got, tt.accepted, o)
			}
			if !tt.accepted && !slices.Contains(o.Conflicts, tt.w.ID) {
				t.Fatal("a refused write must be reported")
			}
		})
	}
}

func TestGate_ExpiredLeaseMayBeReused(t *testing.T) {
	st := openStore(t)
	commit(t, st, Gate(st.View(), []dhcpserver.OutboxOp{write(lease("A", 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0)}, t0.UnixMilli()))
	later := t0.Add(2 * time.Hour).UnixMilli()
	o := Gate(st.View(), []dhcpserver.OutboxOp{write(lease("B", 100, dhcpserver.StateActive, t0.Add(3*time.Hour)), 0)}, later)
	if len(o.Accepted) != 1 {
		t.Fatal("an expired lease of another client may be replaced even with an old base (relay restarted before its first sync)")
	}
}

func TestGate_ConflictIsKept(t *testing.T) {
	st := openStore(t)
	commit(t, st, Gate(st.View(), []dhcpserver.OutboxOp{write(lease("A", 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0)}, t0.UnixMilli()))
	b := write(lease("B", 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0)
	o := Gate(st.View(), []dhcpserver.OutboxOp{b}, t0.UnixMilli())
	commit(t, st, o)
	if st.View().CountOf(dhcpserver.RowConflict) != 1 {
		t.Fatal("the refused write must be stored as a conflict row (first wins, the later one is kept)")
	}
	body, _, _ := st.View().Get(dhcpserver.RowLease, b.ID)
	if l, _ := dhcpserver.DecodeLease(body); l.ClientKey != "A" {
		t.Fatal("the first lease stays")
	}
}

func TestGate_SameRowTwiceInOneBatch(t *testing.T) {
	st := openStore(t)
	first := write(lease("A", 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0)
	second := write(lease("B", 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0)
	o := Gate(st.View(), []dhcpserver.OutboxOp{first, second}, t0.UnixMilli())
	if len(o.Accepted) != 1 || len(o.Conflicts) != 1 {
		t.Fatalf("the second write must see the first in the same batch: %+v", o)
	}
}

func TestGate_History(t *testing.T) {
	st := openStore(t)
	h := lease("A", 100, dhcpserver.StateReleased, t0)
	h.Ended, h.EndReason = t0.Add(time.Minute).UnixMilli(), dhcpserver.EndReused
	w := dhcpserver.OutboxOp{Type: dhcpserver.RowHistory, ID: dhcpserver.HistoryRowID(&h), Body: h.Encode()}
	o := Gate(st.View(), []dhcpserver.OutboxOp{w}, t0.UnixMilli())
	commit(t, st, o)
	again := Gate(st.View(), []dhcpserver.OutboxOp{w}, t0.UnixMilli())
	if len(again.Accepted) != 1 || len(again.Ops) != 0 {
		t.Fatal("a history row is written once and a repeat is accepted without a write")
	}
}

func TestSince(t *testing.T) {
	st := openStore(t)
	var revs []uint64
	for i := byte(0); i < 5; i++ {
		revs = append(revs, commit(t, st, Gate(st.View(), []dhcpserver.OutboxOp{write(lease("A", 100+i, dhcpserver.StateActive, t0.Add(time.Hour)), 0)}, t0.UnixMilli())))
	}
	rows, head := Since(st.View(), 0, 0)
	if len(rows) != 5 || head != revs[4] || rows[0].Rev != revs[0] {
		t.Fatalf("all rows oldest first: %d rows head %d", len(rows), head)
	}
	rows, head = Since(st.View(), revs[1], 2)
	if len(rows) != 2 || head != revs[3] {
		t.Fatalf("limited: %d rows head %d, want 2 and %d", len(rows), head, revs[3])
	}
	rows, head = Since(st.View(), revs[4], 10)
	if len(rows) != 0 || head != revs[4] {
		t.Fatal("nothing newer: no rows, head unchanged")
	}
}

// cluster is a test stand-in for the daemons: one shared store, the gate, and sync rounds per server.
type cluster struct {
	t     *testing.T
	st    *dnsstore.Store
	have  map[*dhcpserver.Server]uint64
	acked map[*dhcpserver.Server][2][]dnsstore.ID
}

func (c *cluster) round(srv *dhcpserver.Server) {
	c.t.Helper()
	rows, head := Since(c.st.View(), c.have[srv], 0)
	ack := c.acked[srv]
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := srv.Exchange(ctx, dhcpserver.ExchangeIn{Accepted: ack[0], Conflicts: ack[1], Rows: rows, Head: head})
	if err != nil {
		c.t.Fatal(err)
	}
	c.have[srv] = out.Have
	o := Gate(c.st.View(), out.Outbox, time.Now().UnixMilli())
	commit(c.t, c.st, o)
	c.acked[srv] = [2][]dnsstore.ID{o.Accepted, o.Conflicts}
}

func (c *cluster) settle(servers ...*dhcpserver.Server) {
	for i := 0; i < 4; i++ {
		for _, s := range servers {
			c.round(s)
		}
	}
}

func coreServer(t *testing.T, seed int64) *dhcpserver.Server {
	t.Helper()
	cfg := &dhcpserver.Config{Scopes: []dhcpserver.Scope{{
		Name: "office", Subnet: netip.MustParsePrefix("10.0.10.0/24"), ServerID: netip.MustParseAddr("10.0.10.1"),
		RangeStart: netip.MustParseAddr("10.0.10.100"), RangeEnd: netip.MustParseAddr("10.0.10.110"),
		Authoritative: true, Probe: dhcpserver.ProbeOff,
	}}}
	store, err := dhcpserver.OpenLeaseStore("/core", faultfs.New(seed), keys)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := dhcpserver.NewEngine(cfg, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv := dhcpserver.NewServer(eng, store, nil, time.Now)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; store.Close() })
	return srv
}

func ask(t *testing.T, srv *dhcpserver.Server, mt dhcpserver.MessageType, mac byte, opts map[uint8][]byte) *dhcpserver.Packet {
	t.Helper()
	p := &dhcpserver.Packet{Op: 1, HType: 1, HLen: 6, XID: uint32(mac), Options: map[uint8][]byte{53: {byte(mt)}}}
	p.CHAddr[5] = mac
	for k, v := range opts {
		p.Options[k] = v
	}
	b, err := dhcpserver.Encode(p, 1500)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan *dhcpserver.Packet, 1)
	if !srv.Submit(b, "office", func(r []byte, _ dhcpserver.Dest) {
		q, _ := dhcpserver.Decode(r)
		got <- q
	}) {
		t.Fatal("submit")
	}
	select {
	case q := <-got:
		return q
	case <-time.After(2 * time.Second):
		return nil
	}
}

func TestTwoCores_LeaseIsKnownOnTheOtherCore(t *testing.T) {
	c := &cluster{t: t, st: openStore(t), have: map[*dhcpserver.Server]uint64{}, acked: map[*dhcpserver.Server][2][]dnsstore.ID{}}
	core1, core2 := coreServer(t, 31), coreServer(t, 32)
	if a := ask(t, core1, dhcpserver.Request, 0xa, map[uint8][]byte{50: {10, 0, 10, 100}}); a == nil || a.MessageType() != dhcpserver.Ack {
		t.Fatal("core 1 must lease .100 to A")
	}
	c.settle(core1, core2)
	off := ask(t, core2, dhcpserver.Discover, 0xb, map[uint8][]byte{50: {10, 0, 10, 100}})
	if off == nil || off.YIAddr == [4]byte{10, 0, 10, 100} {
		t.Fatal("core 2 must know A's lease from the cluster and not offer .100 to B")
	}
	if renew := ask(t, core2, dhcpserver.Request, 0xa, map[uint8][]byte{50: {10, 0, 10, 100}}); renew == nil || renew.MessageType() != dhcpserver.Ack {
		t.Fatal("after a failover A keeps its address on core 2")
	}
}

func TestTwoCores_SplitLeaseResolves(t *testing.T) {
	c := &cluster{t: t, st: openStore(t), have: map[*dhcpserver.Server]uint64{}, acked: map[*dhcpserver.Server][2][]dnsstore.ID{}}
	core1, core2 := coreServer(t, 41), coreServer(t, 42)
	ask(t, core1, dhcpserver.Request, 0xa, map[uint8][]byte{50: {10, 0, 10, 100}})
	ask(t, core2, dhcpserver.Request, 0xb, map[uint8][]byte{50: {10, 0, 10, 100}})
	c.settle(core1, core2)
	if c.st.View().CountOf(dhcpserver.RowConflict) != 1 {
		t.Fatal("exactly one of the two leases must lose and be kept as a conflict")
	}
	body, _, _ := c.st.View().Get(dhcpserver.RowLease, dhcpserver.LeaseRowID("office", [4]byte{10, 0, 10, 100}))
	winner, _ := dhcpserver.DecodeLease(body)
	loserMAC := byte(0xb)
	if winner.HWAddr[5] == 0xb {
		loserMAC = 0xa
	}
	for _, core := range []*dhcpserver.Server{core1, core2} {
		p := ask(t, core, dhcpserver.Request, loserMAC, map[uint8][]byte{50: {10, 0, 10, 100}})
		if p == nil || p.MessageType() != dhcpserver.Nak {
			t.Fatalf("the losing client must get a NAK for .100 on every core, so it does not keep a duplicate address (got %v)", p)
		}
	}
}

func BenchmarkSince_10kLeases(b *testing.B) {
	st, err := dnsstore.Open("/leases", dnsstore.Options{FS: faultfs.New(1), Keys: keys, Create: true})
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	var ops []dnsstore.Op
	for i := 0; i < 10000; i++ {
		l := dhcpserver.Lease{Scope: "office", IP: [4]byte{10, 0, byte(i >> 8), byte(i)}, ClientKey: "c", State: dhcpserver.StateActive, Expiry: 1}
		ops = append(ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(l.Scope, l.IP), Body: l.Encode()})
	}
	if _, err := st.Commit(dnsstore.Batch{Ops: ops}); err != nil {
		b.Fatal(err)
	}
	head := st.View().Rev()
	b.ReportAllocs()
	for b.Loop() {
		if rows, _ := Since(st.View(), head, leaseRows); len(rows) != 0 {
			b.Fatal("idle round must find nothing")
		}
	}
}

const leaseRows = 2000
