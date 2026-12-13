// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsstore

import (
	"errors"
	"testing"

	"dnshived/internal/dnsstore/vfs/faultfs"
)

func openDurable(fs *faultfs.FS, id ID) (*Store, error) {
	return Open(testDir, Options{FS: fs, Keys: testKeys(), Create: true, StoreID: id, SegmentSize: 4096, SnapshotBytes: 1 << 40, DurableCommit: true})
}

func TestDurableCommit_RestartShowsTheLastCommittedState(t *testing.T) {
	fs := faultfs.New(1)
	s, err := openDurable(fs, ID{})
	if err != nil {
		t.Fatal(err)
	}
	id := s.ID()
	leaderRecs(t, s, 1, 0, 5, "a")
	if err := s.AdvanceCommit(3); err != nil {
		t.Fatal(err)
	}
	fs.Crash()
	if s, err = openDurable(fs, id); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.CommitIndex() != 3 || s.View().Rev() != 3 {
		t.Fatalf("commit %d view %d, want 3", s.CommitIndex(), s.View().Rev())
	}
}

// Whatever a crash interrupts, a store never shows less than what a returned AdvanceCommit promised.
func TestDurableCommit_CrashAtEveryOperation(t *testing.T) {
	for _, torn := range []bool{false, true} {
		for at := 1; ; at++ {
			fs := faultfs.New(int64(at))
			s, err := openDurable(fs, ID{})
			if err != nil {
				t.Fatal(err)
			}
			id := s.ID()
			leaderRecs(t, s, 1, 0, 4, "a")
			fs.SetCrashAt(fs.Ops()+at, torn)
			var promised uint64
			for rev := uint64(1); rev <= 4; rev++ {
				if err := s.AdvanceCommit(rev); err != nil {
					break
				}
				promised = rev
			}
			crashed := fs.Crashed()
			fs.Crash()
			if s, err = openDurable(fs, id); err != nil {
				t.Fatalf("torn=%v op %d: reopen: %v", torn, at, err)
			}
			if got := s.View().Rev(); got < promised {
				t.Fatalf("torn=%v op %d: shows %d after promising %d", torn, at, got, promised)
			}
			_ = s.Close()
			if !crashed {
				break
			}
		}
	}
}

func TestDurableCommit_DamagedMarkIsRefused(t *testing.T) {
	fs := faultfs.New(1)
	s, err := openDurable(fs, ID{})
	if err != nil {
		t.Fatal(err)
	}
	id := s.ID()
	leaderRecs(t, s, 1, 0, 2, "a")
	if err := s.AdvanceCommit(2); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if !fs.Poke(testDir+"/"+commitMarkFile, 5, []byte{0xff}) {
		t.Fatal("no mark to damage")
	}
	if s, err = openDurable(fs, id); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("open with a damaged mark: %v %v", s, err)
	}
}
