// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/dnsstore/vfs"
	"dnshived/internal/dnsstore/vfs/faultfs"
)

// A follower whose uncommitted tail differs from the leader's installs a snapshot; the power goes at every step.
func TestInstallSnapshot_PowerCut(t *testing.T) {
	for _, tail := range []int{6, 40} {
		for _, torn := range []bool{false, true} {
			for _, seg := range []int64{600, 1 << 20} {
				t.Run(fmt.Sprintf("tail=%d torn=%v segment=%d", tail, torn, seg), func(t *testing.T) {
					for k := 1; installCut(t, k, tail, torn, seg); k++ {
					}
				})
			}
		}
	}
}

// installCut reports whether the k-th file operation of the install was reached and cut.
func installCut(t *testing.T, k, tail int, torn bool, seg int64) bool {
	t.Helper()
	lf, ff := faultfs.New(1), faultfs.New(int64(k))
	L := openTest(t, lf, true, seg)
	defer L.Close()
	recs := leaderRecs(t, L, 1, 0, 30, "s")
	if err := L.AdvanceCommit(30); err != nil {
		t.Fatal(err)
	}
	_, data, err := L.ExportSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	F := openID(t, ff, true, L.ID(), seg)
	if _, err := F.AppendRecords(1, 0, chainAt0(t, F), recs[:4]); err != nil {
		t.Fatal(err)
	}
	if err := F.AdvanceCommit(4); err != nil {
		t.Fatal(err)
	}
	leaderRecs(t, F, 1, 100, tail, "own")

	ff.SetCrashAt(ff.Ops()+k, torn)
	err = F.InstallSnapshot(data)
	if !ff.Crashed() {
		if err != nil {
			t.Fatalf("cut %d: install: %v", k, err)
		}
		_ = F.Close()
		return false
	}
	ff.Crash()

	F, err = Open(testDir, Options{FS: ff, Keys: testKeys(), StoreID: L.ID(), SegmentSize: seg, SnapshotBytes: 1 << 40})
	if err != nil {
		t.Fatalf("cut %d: the store does not open: %v", k, err)
	}
	if head, _, _ := F.Head(); head < 30 {
		if err := F.InstallSnapshot(data); err != nil {
			t.Fatalf("cut %d: install again at head %d: %v", k, head, err)
		}
	}
	if F.CommitIndex() < 30 {
		// The old log survived and is as long as the snapshot: the leader truncates it, or installs again.
		if err := F.InstallSnapshot(data); err != nil {
			t.Fatalf("cut %d: install again: %v", k, err)
		}
	}
	if F.View().Manifest() != L.View().Manifest() {
		t.Fatalf("cut %d: state differs from the leader", k)
	}
	more := leaderRecs(t, L, 1, 200, 2, "m")
	if _, err := F.AppendRecords(1, 30, recs[29].Chain, more); err != nil {
		t.Fatalf("cut %d: append after recovery: %v", k, err)
	}
	_ = F.Close()
	F = openID(t, ff, false, L.ID(), seg)
	defer F.Close()
	if head, _, _ := F.Head(); head != 32 {
		t.Fatalf("cut %d: head %d after a second restart", k, head)
	}
	if err := F.Verify(); err != nil {
		t.Fatalf("cut %d: %v", k, err)
	}
	return true
}

// pauseFS holds the first snapshot that is being written until released.
type pauseFS struct {
	vfs.FS
	paused  chan struct{}
	release chan struct{}
	used    chan struct{}
}

func (p pauseFS) OpenFile(name string, flag int, perm os.FileMode) (vfs.File, error) {
	f, err := p.FS.OpenFile(name, flag, perm)
	if filepath.Base(name) == "snap.tmp" {
		select {
		case p.used <- struct{}{}:
			close(p.paused)
			<-p.release
		default:
		}
	}
	return f, err
}

func TestSnapshot_TwoAtOnce(t *testing.T) {
	for _, commitBetween := range []bool{false, true} {
		t.Run(fmt.Sprintf("commit between=%v", commitBetween), func(t *testing.T) {
			fs := faultfs.New(1)
			p := pauseFS{FS: fs, paused: make(chan struct{}), release: make(chan struct{}), used: make(chan struct{}, 1)}
			s := openTest(t, p, true, 4096)
			id := s.ID()
			commit := func(n int) {
				if _, err := s.Commit(putBatch(n, "x")); err != nil {
					t.Fatal(err)
				}
			}
			commit(1)
			first, second := make(chan error, 1), make(chan error, 1)
			go func() { first <- s.Snapshot() }()
			<-p.paused
			if commitBetween {
				commit(2)
			}
			go func() { second <- s.Snapshot() }()
			var err2 error
			done := false
			select {
			case err2 = <-second:
				done = true
			case <-time.After(300 * time.Millisecond):
			}
			close(p.release)
			err1 := <-first
			if !done {
				err2 = <-second
			}
			if err1 != nil || err2 != nil {
				t.Fatalf("snapshots: first %v, second %v", err1, err2)
			}
			s.mu.Lock()
			snaps := append([]snapInfo(nil), s.snaps...)
			s.mu.Unlock()
			for _, sn := range snaps {
				v, err := loadSnapshot(fs, filepath.Join(testDir, sn.name), id, testKeys())
				if err != nil || v.rev != sn.rev {
					t.Fatalf("listed snapshot %s cannot be loaded: %v", sn.name, err)
				}
			}
			_ = s.Close()
		})
	}
}

func TestOpen_ReadErrorIsNotATornTail(t *testing.T) {
	fs := faultfs.New(1)
	s := openTest(t, fs, true, 1<<20)
	id := s.ID()
	leaderRecs(t, s, 1, 0, 10, "r")
	if err := s.AdvanceCommit(10); err != nil {
		t.Fatal(err)
	}
	seg := names(fs, "seg-", ".log")[0]
	fs.SetReadError(seg, 600)
	if err := s.Records(1, func(Record) error { return nil }); !errors.Is(err, faultfs.ErrInjected) {
		t.Errorf("reading records: %v", err)
	}
	_ = s.Close()
	if s, err := Open(testDir, Options{FS: fs, Keys: testKeys(), StoreID: id, SegmentSize: 1 << 20, SnapshotBytes: 1 << 40}); !errors.Is(err, faultfs.ErrInjected) {
		t.Errorf("open with a read error: %v", err)
		if err == nil {
			_ = s.Close()
		}
	}
	fs.SetReadError("", 0)
	s = openID(t, fs, false, id, 1<<20)
	defer s.Close()
	if head, _, _ := s.Head(); head != 10 {
		t.Fatalf("records lost after a passing read error: head %d, want 10", head)
	}
}
