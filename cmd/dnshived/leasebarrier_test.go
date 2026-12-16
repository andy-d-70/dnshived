// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"dnshived/internal/dhcprelay"
	"dnshived/internal/dhcpserver"
)

func leaseRoundReply(active bool, have uint64, pending ...dhcpserver.OutboxOp) dhcprelay.LeaseSyncReply {
	return dhcprelay.LeaseSyncReply{OK: true, Active: active, Out: dhcpserver.ExchangeOut{Have: have, Outbox: pending}}
}

func TestLeaseRounds_Settled(t *testing.T) {
	a, b := testWrite("A", 100), testWrite("B", 101)
	func() {
		var r leaseRounds
		round := func(resp dhcprelay.LeaseSyncReply) {
			r.finish(r.begin(), resp)
			time.Sleep(50 * time.Millisecond)
		}
		type result struct {
			rev uint64
			ok  bool
		}
		start := func() chan result {
			done := make(chan result, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer cancel()
				rev, ok := r.settled(ctx, func() {}, func() uint64 { return 5 })
				done <- result{rev, ok}
			}()
			time.Sleep(50 * time.Millisecond)
			return done
		}
		pending := func(done chan result, when string) {
			t.Helper()
			if len(done) != 0 {
				t.Fatalf("settled %s", when)
			}
		}

		round(leaseRoundReply(true, 1))
		old := r.begin()
		done := start()
		r.finish(old, leaseRoundReply(true, 1))
		time.Sleep(50 * time.Millisecond)
		pending(done, "on a round that began before the close")

		round(leaseRoundReply(true, 1, a))
		pending(done, "with a lease unreplicated")
		round(leaseRoundReply(true, 1, a, b))
		pending(done, "with the lease still unreplicated")
		r.noteAcked(9)
		round(leaseRoundReply(true, 1, b))
		if got := <-done; !got.ok || got.rev != 9 {
			t.Fatalf("after the lease was acked at 9 (a later write pending): %+v", got)
		}

		done = start()
		round(leaseRoundReply(true, 1, b))
		if got := <-done; got.ok {
			t.Fatalf("a lease that never replicates must not settle: %+v", got)
		}

		done = start()
		round(leaseRoundReply(false, 0))
		if got := <-done; !got.ok || got.rev != 0 {
			t.Fatalf("a relay that serves nothing itself has nothing to wait for: %+v", got)
		}
	}()
}

func TestLeaseRounds_Applied(t *testing.T) {
	func() {
		var r leaseRounds
		start := func(rev uint64) chan bool {
			done := make(chan bool, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer cancel()
				done <- r.applied(ctx, rev, func() {})
			}()
			time.Sleep(50 * time.Millisecond)
			return done
		}
		done := start(10)
		r.finish(r.begin(), leaseRoundReply(true, 9))
		time.Sleep(50 * time.Millisecond)
		if len(done) != 0 {
			t.Fatal("applied while the relay is one revision short")
		}
		r.finish(r.begin(), leaseRoundReply(true, 10))
		if !<-done {
			t.Fatal("not applied although the relay holds the revision")
		}
		if <-start(11) {
			t.Fatal("applied a revision the relay never got")
		}
		done = start(11)
		r.finish(r.begin(), leaseRoundReply(false, 0))
		if !<-done {
			t.Fatal("a relay that serves nothing itself has nothing to wait for")
		}
	}()
}

func TestLeaseRounds_WithTheSyncLoop(t *testing.T) {
	l := newTestLeaseRuntime(t)
	l.relay = filepath.Join(t.TempDir(), "relay.sock")
	w := testWrite("A", 100)
	var acked atomic.Bool
	var delivered atomic.Uint64
	relay := &fakeRelay{reply: func(_ int, in dhcpserver.ExchangeIn) dhcprelay.LeaseSyncReply {
		for _, id := range in.Accepted {
			if id == w.ID {
				acked.Store(true)
			}
		}
		for _, row := range in.Rows {
			if row.ID == w.ID {
				delivered.Store(row.Rev)
			}
		}
		if acked.Load() {
			return leaseRoundReply(true, in.Head)
		}
		return leaseRoundReply(true, in.Head, w)
	}}
	relay.serve(t, l.relay)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan struct{})
	type result struct {
		rev uint64
		ok  bool
	}
	settled := make(chan result, 1)
	go func() {
		rev, ok := l.rounds.settled(ctx, l.poke, l.store.CommitIndex)
		settled <- result{rev, ok}
	}()
	time.Sleep(50 * time.Millisecond)
	go func() { l.syncLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	got := <-settled
	if !got.ok || !acked.Load() {
		t.Fatalf("settled %+v, acked %v", got, acked.Load())
	}
	if !l.rounds.applied(ctx, got.rev, l.poke) {
		t.Fatalf("revision %d was never applied to the relay", got.rev)
	}
	if rev := delivered.Load(); rev == 0 || rev > got.rev {
		t.Fatalf("the lease reached the relay at revision %d, the handover waited for %d", rev, got.rev)
	}
}
