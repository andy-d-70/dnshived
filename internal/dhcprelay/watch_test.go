// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"net"
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
)

var (
	wt0     = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	vip     = net.IPv4(10, 0, 42, 1).To4()
	coreOne = [4]byte{10, 0, 42, 11}
	coreTwo = [4]byte{10, 0, 42, 12}
)

func wpkt(op uint8, mt dhcpserver.MessageType, xid uint32, mac byte, sid net.IP) *dhcpserver.Packet {
	p := &dhcpserver.Packet{Op: op, HType: 1, HLen: 6, XID: xid, Options: map[uint8][]byte{53: {byte(mt)}}}
	p.CHAddr[5] = mac
	if sid != nil {
		p.Options[54] = sid.To4()
	}
	return p
}

func TestWatcher_MissesAndAlarm(t *testing.T) {
	w := newWatcher(0, 0)
	w.request(wpkt(1, dhcpserver.Discover, 1, 1, nil), wt0)
	if alarm, _ := w.sweep(wt0.Add(defaultWatchGrace - time.Millisecond)); alarm || w.missed.Load() != 0 {
		t.Fatal("inside the grace time nothing is missed")
	}
	if alarm, streak := w.sweep(wt0.Add(defaultWatchGrace)); alarm || streak != 1 {
		t.Fatalf("one miss must not alarm (streak %d)", streak)
	}
	w.request(wpkt(1, dhcpserver.Discover, 2, 2, nil), wt0.Add(5*time.Second))
	alarm, streak := w.sweep(wt0.Add(9 * time.Second))
	if !alarm || streak != 2 {
		t.Fatalf("two misses in a row must alarm: alarm %v streak %d", alarm, streak)
	}
	w.request(wpkt(1, dhcpserver.Discover, 3, 3, nil), wt0.Add(10*time.Second))
	if alarm, _ := w.sweep(wt0.Add(15 * time.Second)); alarm {
		t.Fatal("the alarm is raised once per streak")
	}
	if !w.snapshot().Alarm || w.snapshot().Missed != 3 {
		t.Fatalf("snapshot %+v", w.snapshot())
	}
}

func TestWatcher_AnswerResetsAndLate(t *testing.T) {
	w := newWatcher(0, 0)
	for i := byte(1); i <= 2; i++ {
		w.request(wpkt(1, dhcpserver.Discover, uint32(i), i, nil), wt0)
	}
	if alarm, _ := w.sweep(wt0.Add(5 * time.Second)); !alarm {
		t.Fatal("setup: two misses must alarm")
	}
	res := w.reply(wpkt(2, dhcpserver.Offer, 1, 1, vip), coreOne, vip, wt0.Add(6*time.Second))
	if !res.late || !res.recovered {
		t.Fatalf("a late answer is counted and ends the alarm: %+v", res)
	}
	if w.snapshot().Alarm || w.late.Load() != 1 {
		t.Fatal("alarm must be cleared, one late answer counted")
	}
	w.request(wpkt(1, dhcpserver.Discover, 9, 9, nil), wt0.Add(7*time.Second))
	if alarm, streak := w.sweep(wt0.Add(12 * time.Second)); alarm || streak != 1 {
		t.Fatalf("after an answer the count starts again: alarm %v streak %d", alarm, streak)
	}
}

func TestWatcher_AnswerInTime(t *testing.T) {
	w := newWatcher(0, 0)
	w.request(wpkt(1, dhcpserver.Request, 7, 7, nil), wt0)
	w.reply(wpkt(2, dhcpserver.Ack, 7, 7, vip), coreOne, vip, wt0.Add(time.Second))
	if alarm, streak := w.sweep(wt0.Add(time.Minute)); alarm || streak != 0 || w.answered.Load() != 1 || w.missed.Load() != 0 {
		t.Fatal("an answer within the grace time is not a miss")
	}
}

func TestWatcher_Retransmission(t *testing.T) {
	w := newWatcher(0, 0)
	w.request(wpkt(1, dhcpserver.Discover, 5, 5, nil), wt0)
	w.request(wpkt(1, dhcpserver.Discover, 5, 5, nil), wt0.Add(3*time.Second))
	w.sweep(wt0.Add(10 * time.Second))
	if w.tracked.Load() != 1 || w.missed.Load() != 1 {
		t.Fatalf("a retransmission is the same transaction: tracked %d missed %d", w.tracked.Load(), w.missed.Load())
	}
}

func TestWatcher_IgnoresUnicastKinds(t *testing.T) {
	w := newWatcher(0, 0)
	renew := wpkt(1, dhcpserver.Request, 6, 6, nil)
	renew.CIAddr = [4]byte{10, 0, 42, 100}
	w.request(renew, wt0)
	w.request(wpkt(1, dhcpserver.Release, 8, 8, nil), wt0)
	if w.tracked.Load() != 0 {
		t.Fatal("renewals (answered by unicast) and releases are not tracked")
	}
}

func TestWatcher_Rogue(t *testing.T) {
	w := newWatcher(0, 0)
	w.request(wpkt(1, dhcpserver.Discover, 1, 1, nil), wt0)
	res := w.reply(wpkt(2, dhcpserver.Offer, 1, 1, net.IPv4(192, 168, 1, 1)), [4]byte{192, 168, 1, 1}, vip, wt0.Add(time.Second))
	if !res.rogue || w.rogue.Load() != 1 {
		t.Fatal("an answer with a foreign server id is a rogue answer")
	}
	if w.answered.Load() != 0 {
		t.Fatal("a rogue answer must not count as the cluster answering")
	}
	if snap := w.snapshot(); snap.ForeignServer == "" {
		t.Error("the foreign server's identifier must be in the status")
	}
}

func TestWatcher_Dual(t *testing.T) {
	w := newWatcher(0, 0)
	if res := w.reply(wpkt(2, dhcpserver.Offer, 4, 4, vip), coreOne, vip, wt0); res.dual {
		t.Fatal("first answer is not dual")
	}
	if res := w.reply(wpkt(2, dhcpserver.Offer, 4, 4, vip), coreOne, vip, wt0.Add(time.Second)); res.dual {
		t.Fatal("the same sender answering again (client retried) is not dual")
	}
	res := w.reply(wpkt(2, dhcpserver.Offer, 4, 4, vip), coreTwo, vip, wt0.Add(2*time.Second))
	if !res.dual || res.other != coreOne {
		t.Fatalf("two senders for one request must be dual: %+v", res)
	}
	w.sweep(wt0.Add(answerWindow + 3*time.Second))
	if res := w.reply(wpkt(2, dhcpserver.Offer, 4, 4, vip), coreTwo, vip, wt0.Add(answerWindow+4*time.Second)); res.dual {
		t.Fatal("after the window an old answer no longer counts")
	}
}

func TestWatcher_Bounded(t *testing.T) {
	w := newWatcher(0, 0)
	for i := 0; i < maxWatched+10; i++ {
		w.request(wpkt(1, dhcpserver.Discover, uint32(i), byte(i), nil), wt0)
	}
	if len(w.txs) != maxWatched || w.overflow.Load() != 10 {
		t.Fatalf("table %d overflow %d", len(w.txs), w.overflow.Load())
	}
	w.sweep(wt0.Add(forgetAfter + time.Second))
	if len(w.txs) != 0 {
		t.Fatal("old entries must be forgotten")
	}
}

func TestRelay_WatchRequestOnlyOnStandby(t *testing.T) {
	r, _, ci := newFuzzRelay(t)
	ci.watch.listening.Store(true)
	raw, err := dhcpserver.Encode(wpkt(1, dhcpserver.Discover, 77, 7, nil), 1500)
	if err != nil {
		t.Fatal(err)
	}
	from := &net.UDPAddr{IP: net.IPv4zero, Port: 68}
	if r.gates.allows(ci.gate, time.Now()) {
		r.handleClientRequest(ci, append([]byte(nil), raw...), from)
		if ci.watch.tracked.Load() != 0 {
			t.Fatal("the serving core must not watch its own scope")
		}
	}
	r.gates.revoke(ci.gate.name, "test", time.Now())
	r.handleClientRequest(ci, append([]byte(nil), raw...), from)
	if ci.watch.tracked.Load() != 1 {
		t.Fatal("a standby core must track the request")
	}
	ci.watchActive.Store(false)
	other, _ := dhcpserver.Encode(wpkt(1, dhcpserver.Discover, 78, 8, nil), 1500)
	r.handleClientRequest(ci, other, from)
	if ci.watch.tracked.Load() != 1 {
		t.Fatal("with watching off nothing is tracked")
	}
}
