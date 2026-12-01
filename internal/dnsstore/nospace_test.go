// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsstore

import (
	"errors"
	"math/rand"
	"testing"

	"dnshived/internal/dnsstore/vfs/faultfs"
)

func TestNoSpace_SegmentRolloverRecoversWhenSpaceReturns(t *testing.T) {
	fs := faultfs.New(1)
	s, err := Open(testDir, scenarioOptions(fs, true))
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(7))
	cur := model{}
	full := false
	for i := 0; i < 60 && !full; i++ {
		if i == 3 {
			fs.SetNoSpace(true)
		}
		b := randBatch(r, 12)
		if _, err := s.Commit(b); err != nil {
			if !errors.Is(err, ErrFailed) {
				t.Fatalf("commit on a full disk: %v, want ErrFailed", err)
			}
			full = true
			break
		}
		cur.apply(b)
	}
	if !full {
		t.Fatal("no segment rollover hit the full disk; lower the segment size")
	}
	_ = s.Close()
	fs.SetNoSpace(false)

	s, err = Open(testDir, scenarioOptions(fs, false))
	if err != nil {
		t.Fatalf("reopen after the disk had room again: %v", err)
	}
	checkModel(t, s.View(), cur)
	for i := 0; i < 20; i++ {
		b := putBatch(900+i, "after-full-disk")
		if _, err := s.Commit(b); err != nil {
			t.Fatalf("commit %d after the disk had room again: %v", i, err)
		}
		cur.apply(b)
	}
	_ = s.Close()
	s, err = Open(testDir, scenarioOptions(fs, false))
	if err != nil {
		t.Fatalf("second reopen: %v", err)
	}
	checkModel(t, s.View(), cur)
	if err := s.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	_ = s.Close()
}

func TestRecoveryInfo_RepairedOnlyWhenSomethingWasCut(t *testing.T) {
	if (RecoveryInfo{}).Repaired() {
		t.Error("a clean open reported a repair")
	}
	for _, r := range []RecoveryInfo{{TruncatedBytes: 1}, {DroppedSegment: "seg-1.log"}, {SkippedSnapshots: []string{"snap-1.snap"}}} {
		if !r.Repaired() {
			t.Errorf("%+v not reported", r)
		}
	}
}
