// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsstore

import (
	"fmt"
	"testing"

	"dnshived/internal/dnsstore/vfs/faultfs"
)

// A follower led for a moment and wrote its own record; the leader's record at that revision is from an older term.
func TestReplica_NewerOwnTailIsReplaced(t *testing.T) {
	for _, tc := range []struct{ snapshot, restart bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		t.Run(fmt.Sprintf("snapshot=%v restart=%v", tc.snapshot, tc.restart), func(t *testing.T) {
			ls, fs := faultfs.New(1), faultfs.New(2)
			L := openTest(t, ls, true, 700)
			defer L.Close()
			id := L.ID()
			F := openID(t, fs, true, id, 700)
			defer func() { F.Close() }()
			base := leaderRecs(t, L, 1, 0, 3, "a")
			if _, err := F.AppendRecords(1, 0, chainAt0(t, F), base); err != nil {
				t.Fatal(err)
			}
			if err := F.AdvanceCommit(3); err != nil {
				t.Fatal(err)
			}
			if err := L.AdvanceCommit(3); err != nil {
				t.Fatal(err)
			}
			if tc.snapshot {
				if err := F.Snapshot(); err != nil {
					t.Fatal(err)
				}
				if err := F.Close(); err != nil {
					t.Fatal(err)
				}
				F = openID(t, fs, false, id, 700)
				if err := F.AdvanceCommit(3); err != nil {
					t.Fatal(err)
				}
			}
			theirs, err := L.AppendNoop(2)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := F.AppendNoop(3); err != nil {
				t.Fatal(err)
			}
			if tc.restart {
				if err := F.Close(); err != nil {
					t.Fatal(err)
				}
				F = openID(t, fs, false, id, 700)
			}
			if _, err := F.AppendRecords(4, 3, base[2].Chain, []Record{theirs}); err != nil {
				t.Fatalf("the leader of term 4 must be able to replace the tail: %v", err)
			}
			_, lt, lc := L.Head()
			_, ft, fc := F.Head()
			if lt != ft || lc != fc {
				t.Fatal("the follower does not match the leader")
			}
			if err := F.Verify(); err != nil {
				t.Fatal(err)
			}
			if err := F.Close(); err != nil {
				t.Fatal(err)
			}
			F = openID(t, fs, false, id, 700)
			if _, _, c := F.Head(); c != lc {
				t.Fatal("the replacement must survive a restart")
			}
		})
	}
}

// tailScenario builds a follower whose log continues after the snapshot at 3 with two records of its own (term 5).
// leader holds one record of term 2 at revision 4. installed picks a snapshot received from the leader over a reopen.
func tailScenario(t *testing.T, installed bool, seg int64) (fs *faultfs.FS, F *Store, id ID, prev [32]byte, theirs Record) {
	t.Helper()
	ls := faultfs.New(1)
	fs = faultfs.New(2)
	L := openTest(t, ls, true, seg)
	t.Cleanup(func() { L.Close() })
	id = L.ID()
	F = openID(t, fs, true, id, seg)
	base := leaderRecs(t, L, 1, 0, 3, "a")
	if err := L.AdvanceCommit(3); err != nil {
		t.Fatal(err)
	}
	if installed {
		_, data, err := L.ExportSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if err := F.InstallSnapshot(data); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err := F.AppendRecords(1, 0, chainAt0(t, F), base); err != nil {
			t.Fatal(err)
		}
		if err := F.AdvanceCommit(3); err != nil {
			t.Fatal(err)
		}
		if err := F.Snapshot(); err != nil {
			t.Fatal(err)
		}
		if err := F.Close(); err != nil {
			t.Fatal(err)
		}
		F = openID(t, fs, false, id, seg)
		if err := F.AdvanceCommit(3); err != nil {
			t.Fatal(err)
		}
	}
	theirs, err := L.AppendNoop(2)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := F.AppendNoop(5); err != nil {
			t.Fatal(err)
		}
	}
	return fs, F, id, base[2].Chain, theirs
}

func TestReplica_TailAfterSnapshot_CrashAtEveryOperation(t *testing.T) {
	total := 0
	defer func() { t.Logf("crash points: %d", total) }()
	for _, installed := range []bool{false, true} {
		for _, seg := range []int64{200, 700, 4096} {
			for _, torn := range []bool{false, true} {
				probe, F, _, prev, theirs := tailScenario(t, installed, seg)
				before := probe.Ops()
				if _, err := F.AppendRecords(6, 3, prev, []Record{theirs}); err != nil {
					t.Fatalf("installed=%v seg=%d: %v", installed, seg, err)
				}
				ops := probe.Ops() - before
				if ops < 3 {
					t.Fatalf("installed=%v seg=%d: only %d operations to crash at", installed, seg, ops)
				}
				total += ops
				F.Close()
				for n := 1; n <= ops; n++ {
					label := fmt.Sprintf("installed=%v seg=%d torn=%v crash at op %d/%d", installed, seg, torn, n, ops)
					fs, F, id, prev, theirs := tailScenario(t, installed, seg)
					fs.SetCrashAt(fs.Ops()+n, torn)
					_, _ = F.AppendRecords(6, 3, prev, []Record{theirs})
					fs.Crash()
					_ = F.Close()
					F = openID(t, fs, false, id, seg)
					if err := F.Verify(); err != nil {
						t.Fatalf("%s: %v", label, err)
					}
					if _, c, ok := F.ChainAt(3); !ok || c != prev {
						t.Fatalf("%s: the committed records changed", label)
					}
					if err := F.AdvanceCommit(3); err != nil {
						t.Fatalf("%s: %v", label, err)
					}
					if _, err := F.AppendRecords(6, 3, prev, []Record{theirs}); err != nil {
						t.Fatalf("%s: the leader cannot finish the replacement: %v", label, err)
					}
					if h, _, c := F.Head(); h != 4 || c != theirs.Chain {
						t.Fatalf("%s: head %d does not match the leader", label, h)
					}
					F.Close()
				}
			}
		}
	}
}
