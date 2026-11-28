// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs/faultfs"
)

type sent struct {
	b  []byte
	to net.Addr
}

type fakeConn struct {
	in     chan []byte
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	out    []sent
	notify chan struct{}
}

func newFakeConn() *fakeConn {
	return &fakeConn{in: make(chan []byte, 16), done: make(chan struct{}), notify: make(chan struct{}, 64)}
}

func (c *fakeConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.in:
		return copy(b, p), &net.UDPAddr{IP: net.IPv4(10, 0, 10, 254), Port: 67}, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakeConn) WriteTo(b []byte, to net.Addr) (int, error) {
	c.mu.Lock()
	c.out = append(c.out, sent{b: append([]byte(nil), b...), to: to})
	c.mu.Unlock()
	c.notify <- struct{}{}
	return len(b), nil
}

func (c *fakeConn) Close() error                     { c.once.Do(func() { close(c.done) }); return nil }
func (c *fakeConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

func (c *fakeConn) sentCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.out)
}

func (c *fakeConn) waitReply(t *testing.T) *Packet {
	t.Helper()
	select {
	case <-c.notify:
	case <-time.After(5 * time.Second):
		t.Fatal("no reply")
	}
	c.mu.Lock()
	b := c.out[len(c.out)-1].b
	c.mu.Unlock()
	p, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func newTestServer(t *testing.T, fs *faultfs.FS) (*Server, *fakeConn, *LeaseStore) {
	t.Helper()
	store, err := OpenLeaseStore(storeDir, fs, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(testConfig(t), nil, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	conn := newFakeConn()
	return NewServer(eng, store, []Listener{{Conn: conn, Scope: "office"}}, func() time.Time { return t0 }), conn, store
}

func encodeReq(t *testing.T, p *Packet) []byte {
	t.Helper()
	b, err := Encode(p, maxPacket)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestServer_Run(t *testing.T) {
	srv, conn, store := newTestServer(t, faultfs.New(1))
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- srv.Run(ctx) }()
	conn.in <- []byte("garbage")
	conn.in <- encodeReq(t, req(Discover, macA, nil))
	off := conn.waitReply(t)
	conn.in <- encodeReq(t, req(Request, macA, map[uint8][]byte{optServerID: serverID, optRequestedIP: off.YIAddr[:]}))
	ack := conn.waitReply(t)
	if ack.MessageType() != Ack || ack.YIAddr != off.YIAddr {
		t.Fatalf("got %d for %v", ack.MessageType(), ack.YIAddr)
	}
	ls, err := store.Leases()
	if err != nil || len(ls) != 1 || ls[0].IP != ack.YIAddr {
		t.Fatalf("lease must be in the store before the ACK is sent: %+v %v", ls, err)
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatalf("Run after cancel: %v", err)
	}
	if srv.Stats.Malformed.Load() != 1 || srv.Stats.Replies.Load() != 2 {
		t.Fatalf("stats: malformed %d replies %d", srv.Stats.Malformed.Load(), srv.Stats.Replies.Load())
	}
	store.Close()
}

func TestServer_GroupCommit(t *testing.T) {
	srv, conn, store := newTestServer(t, faultfs.New(2))
	defer store.Close()
	var batch []inbound
	for i := byte(0); i < 5; i++ {
		mac := [6]byte{2, 0, 0, 0, 0, i}
		batch = append(batch, inbound{b: encodeReq(t, req(Request, mac, map[uint8][]byte{optRequestedIP: {10, 0, 10, 100 + i}}))})
	}
	before := store.Rev()
	if err := srv.process(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	if got := store.Rev() - before; got != 1 {
		t.Fatalf("5 leases took %d commits, want 1", got)
	}
	if conn.sentCount() != 5 {
		t.Fatalf("sent %d replies, want 5", conn.sentCount())
	}
	ls, _ := store.Leases()
	if len(ls) != 5 {
		t.Fatalf("store holds %d leases, want 5", len(ls))
	}
}

func TestServer_CommitFailureSendsNothing(t *testing.T) {
	fs := faultfs.New(3)
	srv, conn, store := newTestServer(t, fs)
	defer store.Close()
	fs.InjectSyncError(1)
	err := srv.process(context.Background(), []inbound{{b: encodeReq(t, req(Request, macA, map[uint8][]byte{optRequestedIP: {10, 0, 10, 100}}))}})
	if err == nil {
		t.Fatal("a failed commit must stop the server")
	}
	if conn.sentCount() != 0 {
		t.Fatal("no ACK may leave when its lease is not on disk")
	}
	ctx := context.Background()
	conn.in <- encodeReq(t, req(Request, macB, map[uint8][]byte{optRequestedIP: {10, 0, 10, 101}}))
	if err := srv.Run(ctx); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("Run on a failed store must return the commit error, got %v", err)
	}
	if conn.sentCount() != 0 {
		t.Fatal("nothing may be sent after the failure")
	}
}

func TestServer_OffersOnlyNeedNoCommit(t *testing.T) {
	srv, conn, store := newTestServer(t, faultfs.New(4))
	defer store.Close()
	before := store.Rev()
	if err := srv.process(context.Background(), []inbound{{b: encodeReq(t, req(Discover, macA, nil))}}); err != nil {
		t.Fatal(err)
	}
	if store.Rev() != before || conn.sentCount() != 1 {
		t.Fatal("an OFFER is sent without a store write")
	}
}

type fakeProber struct {
	mu    sync.Mutex
	busy  func(ip [4]byte) bool
	calls [][4]byte
	block bool
}

func (f *fakeProber) Probe(ctx context.Context, _, _ string, ip [4]byte) (bool, error) {
	f.mu.Lock()
	f.calls = append(f.calls, ip)
	block, busy := f.block, f.busy
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return false, ctx.Err()
	}
	return busy(ip), nil
}

func (f *fakeProber) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func newProbingServer(t *testing.T, fs *faultfs.FS, prober Prober) (*Server, *fakeConn, *LeaseStore) {
	t.Helper()
	store, err := OpenLeaseStore(storeDir, fs, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig(t)
	c.Scopes[0].Probe = ProbeICMP
	eng, err := NewEngine(c, nil, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	conn := newFakeConn()
	srv := NewServer(eng, store, []Listener{{Conn: conn, Scope: "office"}}, func() time.Time { return t0 })
	if prober != nil {
		srv.Prober = prober
	}
	return srv, conn, store
}

func TestServer_ProbeSkipsBusyAddress(t *testing.T) {
	var first [4]byte
	fp := &fakeProber{}
	fp.busy = func(ip [4]byte) bool {
		if first == ([4]byte{}) {
			first = ip
			return true
		}
		return false
	}
	srv, conn, store := newProbingServer(t, faultfs.New(5), fp)
	defer store.Close()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- srv.Run(ctx) }()
	conn.in <- encodeReq(t, req(Discover, macA, nil))
	off := conn.waitReply(t)
	cancel()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if off.MessageType() != Offer || off.YIAddr == first || fp.count() != 2 {
		t.Fatalf("offer %v after %d probes; first probed %v answered and must be skipped", off.YIAddr, fp.count(), first)
	}
}

func TestServer_ProbeAttemptLimit(t *testing.T) {
	fp := &fakeProber{busy: func([4]byte) bool { return true }}
	srv, conn, store := newProbingServer(t, faultfs.New(6), fp)
	defer store.Close()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- srv.Run(ctx) }()
	conn.in <- encodeReq(t, req(Discover, macA, nil))
	deadline := time.Now().Add(5 * time.Second)
	for srv.Stats.ProbeDrops.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if fp.count() != maxProbeAttempts || conn.sentCount() != 0 {
		t.Fatalf("%d probes, %d replies; want %d probes and no reply", fp.count(), conn.sentCount(), maxProbeAttempts)
	}
}

func TestServer_NoProberServesAnyway(t *testing.T) {
	srv, conn, store := newProbingServer(t, faultfs.New(7), nil)
	defer store.Close()
	if err := srv.process(context.Background(), []inbound{{b: encodeReq(t, req(Discover, macA, nil))}}); err != nil {
		t.Fatal(err)
	}
	if conn.sentCount() != 1 {
		t.Fatal("without a prober the offer goes out at once")
	}
}

func TestServer_RunWaitsForProbes(t *testing.T) {
	fp := &fakeProber{block: true}
	srv, conn, store := newProbingServer(t, faultfs.New(8), fp)
	defer store.Close()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- srv.Run(ctx) }()
	conn.in <- encodeReq(t, req(Discover, macA, nil))
	deadline := time.Now().Add(5 * time.Second)
	for fp.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return: a running probe was not cancelled")
	}
}

func TestServer_Submit(t *testing.T) {
	store, err := OpenLeaseStore(storeDir, faultfs.New(9), testKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	eng, err := NewEngine(testConfig(t), nil, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(eng, store, nil, func() time.Time { return t0 })
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- srv.Run(ctx) }()
	type got struct {
		p      *Packet
		dest   Dest
		leases int
	}
	replies := make(chan got, 2)
	cb := func(b []byte, d Dest) {
		p, err := Decode(b)
		if err != nil {
			t.Error(err)
			return
		}
		ls, _ := store.Leases()
		replies <- got{p: p, dest: d, leases: len(ls)}
	}
	if !srv.Submit(encodeReq(t, req(Discover, macA, nil)), "office", cb) {
		t.Fatal("submit refused")
	}
	off := <-replies
	if !srv.Submit(encodeReq(t, req(Request, macA, map[uint8][]byte{optServerID: serverID, optRequestedIP: off.p.YIAddr[:]})), "office", cb) {
		t.Fatal("submit refused")
	}
	ack := <-replies
	cancel()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if off.p.MessageType() != Offer || ack.p.MessageType() != Ack || ack.leases != 1 {
		t.Fatalf("offer %d, ack %d, leases on disk when the ACK was handed over: %d", off.p.MessageType(), ack.p.MessageType(), ack.leases)
	}
	if !ack.dest.Broadcast {
		t.Fatal("the destination is handed to the caller unchanged")
	}
}

func ackLease(t *testing.T, srv *Server, mac [6]byte, ip byte) {
	t.Helper()
	if err := srv.process(context.Background(), []inbound{{b: encodeReq(t, req(Request, mac, map[uint8][]byte{optRequestedIP: {10, 0, 10, ip}}))}}); err != nil {
		t.Fatal(err)
	}
}

func runServer(t *testing.T, srv *Server) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- srv.Run(ctx) }()
	return func() {
		cancel()
		if err := <-errc; err != nil {
			t.Fatalf("Run: %v", err)
		}
	}
}

func exchange(t *testing.T, srv *Server, in ExchangeIn) ExchangeOut {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := srv.Exchange(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func remoteRow(t *testing.T, client string, ip byte, rev uint64) RemoteRow {
	t.Helper()
	l := Lease{Scope: "office", IP: [4]byte{10, 0, 10, ip}, ClientKey: client, State: StateActive,
		Start: t0.UnixMilli(), Expiry: t0.Add(time.Hour).UnixMilli(), LeaseSecs: 3600}
	return RemoteRow{ID: leaseRowID("office", l.IP), Rev: rev, Body: l.encode()}
}

func TestServer_OutboxMarkedInSameCommit(t *testing.T) {
	srv, _, store := newTestServer(t, faultfs.New(20))
	defer store.Close()
	before := store.Rev()
	ackLease(t, srv, macA, 100)
	if store.Rev()-before != 1 {
		t.Fatal("lease and marker must share one commit")
	}
	ob, err := store.Outbox()
	if err != nil || len(ob) != 1 || ob[0].Type != rowLease || ob[0].Base != 0 {
		t.Fatalf("outbox %+v %v", ob, err)
	}
}

func TestServer_OutboxSurvivesRestart(t *testing.T) {
	fs := faultfs.New(21)
	srv, _, store := newTestServer(t, fs)
	ackLease(t, srv, macA, 100)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store2, err := OpenLeaseStore(storeDir, fs, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	eng, err := NewEngine(testConfig(t), nil, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	srv2 := NewServer(eng, store2, nil, func() time.Time { return t0 })
	stop := runServer(t, srv2)
	out := exchange(t, srv2, ExchangeIn{})
	stop()
	if len(out.Outbox) != 1 || out.Outbox[0].Type != rowLease {
		t.Fatalf("after a restart the unconfirmed write is sent again: %+v", out.Outbox)
	}
}

func TestServer_ExchangeAck(t *testing.T) {
	srv, _, store := newTestServer(t, faultfs.New(22))
	defer store.Close()
	ackLease(t, srv, macA, 100)
	stop := runServer(t, srv)
	first := exchange(t, srv, ExchangeIn{})
	if len(first.Outbox) != 1 {
		t.Fatal("setup")
	}
	out := exchange(t, srv, ExchangeIn{Accepted: []dnsstore.ID{first.Outbox[0].ID}})
	stop()
	if len(out.Outbox) != 0 {
		t.Fatal("a confirmed write leaves the outbox")
	}
	if ob, _ := store.Outbox(); len(ob) != 0 {
		t.Fatal("its marker is removed from the store")
	}
}

func TestServer_ExchangeRemoteRows(t *testing.T) {
	srv, _, store := newTestServer(t, faultfs.New(23))
	defer store.Close()
	stop := runServer(t, srv)
	out := exchange(t, srv, ExchangeIn{Rows: []RemoteRow{remoteRow(t, "B", 105, 7)}, Head: 7})
	if out.Have != 7 {
		t.Fatalf("have %d, want 7", out.Have)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := make(chan Dest, 1)
	if !srv.Submit(encodeReq(t, req(Discover, macA, map[uint8][]byte{optRequestedIP: {10, 0, 10, 105}})), "office", func(b []byte, d Dest) {
		p, _ := Decode(b)
		if p.YIAddr == [4]byte{10, 0, 10, 105} {
			t.Error("an address the cluster leased to B was offered to A")
		}
		got <- d
	}) {
		t.Fatal("submit")
	}
	select {
	case <-got:
	case <-ctx.Done():
		t.Fatal("no offer")
	}
	stop()
	ls, _ := store.Leases()
	if len(ls) != 1 || ls[0].ClientKey != "B" {
		t.Fatalf("the cluster row must be mirrored locally: %+v", ls)
	}
}

func TestServer_ExchangeHoldsRemoteWhilePending(t *testing.T) {
	for _, outcome := range []string{"accepted", "conflict"} {
		t.Run(outcome, func(t *testing.T) {
			srv, _, store := newTestServer(t, faultfs.New(24))
			defer store.Close()
			ackLease(t, srv, macA, 100)
			stop := runServer(t, srv)
			remote := remoteRow(t, "B", 100, 9)
			exchange(t, srv, ExchangeIn{Rows: []RemoteRow{remote}, Head: 9})
			if ls, _ := store.Leases(); ls[0].ClientKey == "B" {
				t.Fatal("a cluster row must wait while a local write of the same row is unconfirmed")
			}
			in := ExchangeIn{Accepted: []dnsstore.ID{remote.ID}}
			if outcome == "conflict" {
				in = ExchangeIn{Conflicts: []dnsstore.ID{remote.ID}}
			}
			out := exchange(t, srv, in)
			stop()
			ls, _ := store.Leases()
			want := string(append([]byte{1}, macA[:]...))
			if outcome == "conflict" {
				want = "B"
			}
			if len(out.Outbox) != 0 || ls[0].ClientKey != want {
				t.Fatalf("after %s the row belongs to %q, outbox %d", outcome, ls[0].ClientKey, len(out.Outbox))
			}
		})
	}
}

// TestServer_OutboxCrashAtEveryIOPoint: after a crash during a lease commit the store is either without the
// lease or holds it together with its marker; the outbox always loads.
func TestServer_OutboxCrashAtEveryIOPoint(t *testing.T) {
	clean := faultfs.New(0)
	srv, _, store := newTestServer(t, clean)
	start := clean.Ops()
	ackLease(t, srv, macA, 100)
	total := clean.Ops() - start
	store.Close()
	for n := 1; n <= total; n++ {
		for _, torn := range []bool{false, true} {
			t.Run(fmt.Sprintf("op%d_torn%v", n, torn), func(t *testing.T) {
				fs := faultfs.New(int64(n))
				srv, _, store := newTestServer(t, fs)
				fs.SetCrashAt(fs.Ops()+n, torn)
				_ = srv.process(context.Background(), []inbound{{b: encodeReq(t, req(Request, macA, map[uint8][]byte{optRequestedIP: {10, 0, 10, 100}}))}})
				_ = store
				fs.Crash()
				st, err := OpenLeaseStore(storeDir, fs, testKeys)
				if err != nil {
					t.Fatalf("reopen: %v", err)
				}
				defer st.Close()
				ob, err := st.Outbox()
				if err != nil {
					t.Fatalf("outbox after crash: %v", err)
				}
				ls, _ := st.Leases()
				if len(ls) != len(ob) {
					t.Fatalf("%d leases but %d markers: lease and marker must be written together", len(ls), len(ob))
				}
			})
		}
	}
}

func TestServer_SubmitShared(t *testing.T) {
	store, err := OpenLeaseStore(storeDir, faultfs.New(11), testKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	eng, err := NewEngine(testConfig(t), nil, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(eng, store, nil, func() time.Time { return t0 })
	pkt := encodeReq(t, req(Discover, macA, nil))
	nop := func([]byte, Dest) {}
	flood, other := NewQueueShare(100), NewQueueShare(100)
	for i := range minQueueShare {
		if !srv.SubmitShared(pkt, "office", flood, nop) {
			t.Fatalf("request %d within the share refused", i)
		}
	}
	if srv.SubmitShared(pkt, "office", flood, nop) {
		t.Fatal("a source over its share must be refused")
	}
	if !srv.SubmitShared(pkt, "office", other, nop) {
		t.Fatal("another source keeps its share while one floods")
	}
	if flood.Queued() != minQueueShare || srv.Stats.Overflow.Load() != 1 {
		t.Fatalf("queued %d, overflow %d", flood.Queued(), srv.Stats.Overflow.Load())
	}
	big := NewQueueShare(0)
	accepted := 0
	for srv.SubmitShared(pkt, "office", big, nop) {
		accepted++
	}
	if accepted != inQueue-minQueueShare-1 || big.Queued() != accepted {
		t.Fatalf("a full queue must not leave the share counted: accepted %d, queued %d", accepted, big.Queued())
	}
	stop := runServer(t, srv)
	defer stop()
	deadline := time.Now().Add(5 * time.Second)
	for flood.Queued()+other.Queued()+big.Queued() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("shares not released after the server took the requests: %d %d %d", flood.Queued(), other.Queued(), big.Queued())
		}
		time.Sleep(time.Millisecond)
	}
	if !srv.SubmitShared(pkt, "office", flood, nop) {
		t.Fatal("a released share accepts again")
	}
}

func BenchmarkSubmit(b *testing.B) {
	for _, shared := range []bool{false, true} {
		b.Run(map[bool]string{false: "plain", true: "shared"}[shared], func(b *testing.B) {
			srv := &Server{in: make(chan inbound, inQueue)}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for in := range srv.in {
					in.dequeued()
				}
			}()
			var share *QueueShare
			if shared {
				share = &QueueShare{limit: inQueue}
			}
			pkt := make([]byte, 300)
			nop := func([]byte, Dest) {}
			b.ReportAllocs()
			for b.Loop() {
				for !srv.SubmitShared(pkt, "office", share, nop) {
				}
			}
			close(srv.in)
			<-done
		})
	}
}
