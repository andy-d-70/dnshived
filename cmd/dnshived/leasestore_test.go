// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"dnshived/internal/dhcprelay"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs"
)

func newTestLeaseRuntime(t *testing.T) *leaseRuntime {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "leasestore")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keys, id, token := leaseStoreIdentity("test-psk")
	st, err := dnsstore.Open(dir, dnsstore.Options{Keys: keys, Create: true, StoreID: id})
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"core-1"}
	node, err := dnsrepl.New(dnsrepl.Config{ID: "core-1", Membership: dnsMembership(ids)}, st, vfs.OS{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	l := &leaseRuntime{store: st, node: node, token: token, kick: make(chan struct{}, 1), addrOf: func(string) (string, bool) { return "", false }}
	l.drv = dnsrepl.NewDriver(node, &dnsrepl.HTTPTransport{Client: nil, Addr: l.addrOf, Prefix: leaseReplPrefix}, dnsrepl.DriverConfig{
		Permit: func() bool { return true }, OnCommit: l.poke, Log: func(string, ...any) {},
	})
	l.drv.Start()
	t.Cleanup(func() { l.drv.Stop(); st.Close() })
	deadline := time.Now().Add(10 * time.Second)
	for l.node.Role() != dnsrepl.Leader {
		if time.Now().After(deadline) {
			t.Fatal("a single voter must lead")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return l
}

func testWrite(client string, ip byte) dhcpserver.OutboxOp {
	now := time.Now()
	l := dhcpserver.Lease{Scope: "office", IP: [4]byte{10, 0, 10, ip}, ClientKey: client, State: dhcpserver.StateActive,
		Start: now.UnixMilli(), Expiry: now.Add(time.Hour).UnixMilli(), LeaseSecs: 3600}
	return dhcpserver.OutboxOp{Type: dhcpserver.RowLease, ID: dhcpserver.LeaseRowID(l.Scope, l.IP), Body: l.Encode()}
}

func TestLeaseRuntime_GateAndCommit(t *testing.T) {
	l := newTestLeaseRuntime(t)
	a := testWrite("A", 100)
	ans, err := l.propose([]dhcpserver.OutboxOp{a})
	if err != nil || len(ans.Accepted) != 1 || ans.Rev == 0 {
		t.Fatalf("first write: %+v %v", ans, err)
	}
	if l.store.CommitIndex() < ans.Rev {
		t.Fatal("the answer comes after the commit")
	}
	ans, err = l.propose([]dhcpserver.OutboxOp{testWrite("B", 100)})
	if err != nil || len(ans.Conflicts) != 1 {
		t.Fatalf("B over A's active lease with a stale base must conflict: %+v %v", ans, err)
	}
	if l.store.View().CountOf(dhcpserver.RowConflict) != 1 {
		t.Fatal("the refused write is kept")
	}
}

type fakeRelay struct {
	mu    sync.Mutex
	got   []dhcpserver.ExchangeIn
	reply func(n int, in dhcpserver.ExchangeIn) dhcprelay.LeaseSyncReply
}

func (f *fakeRelay) serve(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var req dhcprelay.LeaseSyncRequest
			if err := json.NewDecoder(c).Decode(&req); err == nil {
				f.mu.Lock()
				f.got = append(f.got, req.In)
				n := len(f.got)
				f.mu.Unlock()
				_ = json.NewEncoder(c).Encode(f.reply(n, req.In))
			}
			c.Close()
		}
	}()
}

func (f *fakeRelay) rounds() []dhcpserver.ExchangeIn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func TestLeaseRuntime_SyncLoop(t *testing.T) {
	l := newTestLeaseRuntime(t)
	l.relay = filepath.Join(t.TempDir(), "relay.sock")
	w := testWrite("A", 100)
	relay := &fakeRelay{reply: func(n int, in dhcpserver.ExchangeIn) dhcprelay.LeaseSyncReply {
		out := dhcpserver.ExchangeOut{Have: in.Head}
		if n == 1 {
			out.Outbox = []dhcpserver.OutboxOp{w}
		}
		return dhcprelay.LeaseSyncReply{OK: true, Active: true, Out: out}
	}}
	relay.serve(t, l.relay)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.syncLoop(ctx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	var acked, rowSeen bool
	for time.Now().Before(deadline) && !(acked && rowSeen) {
		for _, in := range relay.rounds() {
			acked = acked || slices.Contains(in.Accepted, w.ID)
			for _, r := range in.Rows {
				rowSeen = rowSeen || r.ID == w.ID
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if !acked || !rowSeen {
		t.Fatalf("the relay's write must be acked and come back as a committed row (acked %v, row %v)", acked, rowSeen)
	}
}

func TestCommittedOnly(t *testing.T) {
	rows := []dhcpserver.RemoteRow{{Rev: 3}, {Rev: 5}, {Rev: 7}}
	got, head := committedOnly(rows, 7, 5)
	if len(got) != 2 || head != 5 {
		t.Fatalf("rows above the commit index are held back: %d rows head %d", len(got), head)
	}
	got, head = committedOnly(rows, 7, 2)
	if len(got) != 0 || head != 2 {
		t.Fatalf("nothing committed yet: %d rows head %d", len(got), head)
	}
	if got, head = committedOnly(rows, 7, 9); len(got) != 3 || head != 7 {
		t.Fatal("all committed")
	}
}

func TestLeaseRuntime_UpdateHealth(t *testing.T) {
	l := newTestLeaseRuntime(t)
	now := time.Now()
	l.updateHealth(now)
	if l.healthy.Load() {
		t.Fatal("not healthy before a leader was seen for 30 s")
	}
	l.updateHealth(now.Add(leaseHealthyAfter))
	if !l.healthy.Load() {
		t.Fatal("healthy after 30 s with a leader")
	}
}
