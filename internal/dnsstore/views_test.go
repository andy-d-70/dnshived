// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsstore

import (
	"runtime"
	"testing"

	"dnshived/internal/dnsstore/vfs/faultfs"
)

// bulk makes n rows spread over all partitions, as a change to many items is.
func bulk(set, n int) Batch {
	b := Batch{Origin: 1, Author: "t"}
	for i := range n {
		id := idN(set*n + i)
		id[0] = byte(set*n + i)
		b.Ops = append(b.Ops, Op{Kind: OpPut, Type: 1, ID: id, Body: []byte("row")})
	}
	return b
}

func heldViews(s *Store) (held int, oldest uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.ring {
		if e.view != nil {
			if held == 0 {
				oldest = e.rev
			}
			held++
		}
	}
	// what sits behind the slice's length must not keep a state alive either
	for _, e := range s.ring[len(s.ring):cap(s.ring)] {
		if e.view != nil {
			held++
		}
	}
	return held, oldest
}

// A state below the commit point is never needed again: the log is not cut there.
func TestViews_OnlyTheCommittedAndTentativeStatesAreHeld(t *testing.T) {
	fs := faultfs.New(1)
	s := openTest(t, fs, true, 1<<20)
	for i := range 700 {
		if _, err := s.Commit(bulk(i, 3)); err != nil {
			t.Fatal(err)
		}
	}
	if held, oldest := heldViews(s); held != 1 || oldest != s.View().Rev() {
		t.Fatalf("after 700 commits %d states are held, oldest %d (committed %d)", held, oldest, s.View().Rev())
	}
	if _, _, ok := s.ChainAt(s.View().Rev() - 300); !ok {
		t.Error("catch-up still needs term and chain of older records")
	}

	committed := s.View().Rev()
	for i := range 5 {
		if _, err := s.AppendLocal(s.HeadView().Term(), bulk(1000+i, 3)); err != nil {
			t.Fatal(err)
		}
	}
	if held, oldest := heldViews(s); held != 6 || oldest != committed {
		t.Fatalf("with 5 unconfirmed records %d states are held, oldest %d", held, oldest)
	}
	if err := s.AdvanceCommit(committed + 2); err != nil {
		t.Fatal(err)
	}
	if held, oldest := heldViews(s); held != 4 || oldest != committed+2 {
		t.Fatalf("after two were confirmed: %d states, oldest %d", held, oldest)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = openTest(t, fs, false, 1<<20)
	defer s.Close()
	// The last confirmation is not on disk by itself: the records carry the commit point of their time.
	if held, oldest := heldViews(s); oldest != s.View().Rev() || held != int(s.HeadView().Rev()-s.View().Rev())+1 {
		t.Fatalf("after reopening: %d states, oldest %d, committed %d, head %d", held, oldest, s.View().Rev(), s.HeadView().Rev())
	}
}

// Every unconfirmed record can still be cut away, back to the committed one.
func TestViews_CutBackToEveryTentativeRevision(t *testing.T) {
	for cut := range 6 {
		s := openTest(t, faultfs.New(1), true, 1<<20)
		for i := range 20 {
			if _, err := s.Commit(bulk(i, 3)); err != nil {
				t.Fatal(err)
			}
		}
		committed := s.View().Rev()
		want := map[uint64]int{committed: s.View().Len()}
		for i := range 5 {
			if _, err := s.AppendLocal(s.HeadView().Term(), bulk(100+i, 3)); err != nil {
				t.Fatal(err)
			}
			want[s.HeadView().Rev()] = s.HeadView().Len()
		}
		to := committed + uint64(cut)
		if err := s.TruncateAfter(to); err != nil {
			t.Fatalf("cut to %d (committed %d): %v", to, committed, err)
		}
		if got := s.HeadView(); got.Rev() != to || got.Len() != want[to] {
			t.Fatalf("cut to %d: head %d with %d rows, want %d", to, got.Rev(), got.Len(), want[to])
		}
		if _, err := s.AppendLocal(s.HeadView().Term(), bulk(500, 3)); err != nil {
			t.Fatalf("append after cutting to %d: %v", to, err)
		}
		if err := s.TruncateAfter(committed - 1); err == nil {
			t.Fatal("a committed record was cut")
		}
		s.Close()
	}
}

// Many writes that each touch every part of the data must not keep one full copy per write.
func TestViews_BulkWritesDoNotPileUpMemory(t *testing.T) {
	s := openTest(t, faultfs.New(1), true, 1<<24)
	defer s.Close()
	rows := bulk(0, 4000)
	if _, err := s.Commit(rows); err != nil {
		t.Fatal(err)
	}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	for range 300 {
		if _, err := s.Commit(rows); err != nil { // the same rows again: the data does not grow
			t.Fatal(err)
		}
	}
	// The fake file system holds the log in memory, which is not the store's cost: allow for it.
	logBytes := uint64(300 * 4000 * 80)
	if grown := heap() - before; grown > logBytes*2 {
		t.Errorf("%d MB more after 300 bulk writes of the same rows (the log itself is about %d MB)", grown>>20, logBytes>>20)
	} else {
		t.Logf("%d MB more, the log in memory is about %d MB", grown>>20, logBytes>>20)
	}
}

// A store opened from a snapshot lets go of the snapshot's state once the commit point has moved past it.
func TestViews_SnapshotStateIsReleased(t *testing.T) {
	fs := faultfs.New(1)
	s := openTest(t, fs, true, 1<<20)
	if _, err := s.Commit(bulk(0, 500)); err != nil {
		t.Fatal(err)
	}
	if err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, fs, false, 1<<20)
	defer s.Close()
	at := s.View().Rev()
	// at the snapshot's revision the log can still be cut back to it
	if _, err := s.AppendLocal(s.HeadView().Term(), bulk(1, 3)); err != nil {
		t.Fatal(err)
	}
	if err := s.TruncateAfter(at); err != nil || s.HeadView().Len() != 500 {
		t.Fatalf("cut back to the snapshot: %v, %d rows", err, s.HeadView().Len())
	}
	if _, err := s.Commit(bulk(2, 3)); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	base := s.base
	s.mu.Unlock()
	if base.rev != at || base.rows != 0 || base.shards[0] != nil {
		t.Errorf("the snapshot's state is still held: revision %d, %d rows", base.rev, base.rows)
	}
	if _, _, ok := s.ChainAt(at); !ok {
		t.Error("its term and chain are still needed")
	}
}
