// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package cfgjournal

import (
	"errors"
	"fmt"
	"testing"

	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs/faultfs"
)

func chainOf(s *dnsstore.Store) func(uint64) ([32]byte, bool) {
	return func(rev uint64) ([32]byte, bool) {
		_, c, ok := s.ChainAt(rev)
		return c, ok
	}
}

// stuckPair is one journal with a healthy core A and a core B whose document diverged, so B's replay conflicts.
func stuckPair(t *testing.T, bContent map[string]any, fsB *faultfs.FS) (s *dnsstore.Store, wA, wB *Writer, dA, dB *Document, rev uint64) {
	t.Helper()
	s = newStore(t)
	fsA := faultfs.New(2)
	seed(t, fsA, map[string]any{"log_level": "info", "n": 1})
	seed(t, fsB, bContent)
	dA, dB = docOn(fsA), docOn(fsB)
	wA, wB = NewWriter(New(s.Commit), dA, s.View), NewWriter(New(s.Commit), dB, s.View)
	r, err := wA.Propose(Meta{Author: "ann"}, []Entry{set("log_level", `"info"`, `"debug"`)})
	if err != nil {
		t.Fatal(err)
	}
	var ce *ConflictError
	if _, _, err := wB.Sync(); !errors.As(err, &ce) {
		t.Fatalf("B must be stuck: %v", err)
	}
	return s, wA, wB, dA, dB, r.Rev
}

func TestResync_TakesTheHealthyCopyAndKeepsTheOwnValues(t *testing.T) {
	s, _, wB, dA, dB, rev := stuckPair(t, map[string]any{"log_level": "warn", "n": 1}, faultfs.New(3))
	snap, err := Export(dA, chainOf(s))
	if err != nil {
		t.Fatal(err)
	}
	res, err := wB.Resync(snap, Meta{Author: "resync from core-1"}, chainOf(s), DefaultBrake, nil)
	if err != nil || res.From != 0 || res.To != rev || len(res.Changed) != 1 || res.KeptAtRev == 0 {
		t.Fatalf("resync: %+v %v", res, err)
	}
	tree, at, _, err := dB.Load()
	if err != nil || at != rev || tree.(map[string]any)["log_level"] != "debug" {
		t.Fatalf("B holds the journal's state: %v at %d %v", tree, at, err)
	}
	recs, err := Since(s.View(), rev)
	if err != nil || len(recs) != 1 || recs[0].Doc != ConflictDoc("cluster") || string(recs[0].Old) != `"debug"` || string(recs[0].New) != `"warn"` || recs[0].Author != "resync from core-1" {
		t.Fatalf("B's own value must be kept in the conflict log with both values: %+v %v", recs, err)
	}
	if _, _, err := wB.Sync(); err != nil {
		t.Fatalf("B follows the journal again: %v", err)
	}
}

func TestResync_RefusesWhatItCannotTrust(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(s *Snapshot)
	}{
		{"another journal's history", func(s *Snapshot) { s.Chain[0] ^= 1 }},
		{"content changed on the way", func(s *Snapshot) { s.Tree = []byte(`{"log_level":"trace","n":1}`) }},
		{"another document", func(s *Snapshot) { s.Doc = "templates" }},
		{"not ahead", func(s *Snapshot) { s.Rev = 0 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fsB := faultfs.New(3)
			s, _, wB, dA, dB, _ := stuckPair(t, map[string]any{"log_level": "warn", "n": 1}, fsB)
			snap, err := Export(dA, chainOf(s))
			if err != nil {
				t.Fatal(err)
			}
			tt.edit(&snap)
			before, _ := fsB.Raw("/etc/cluster.json")
			head := s.View().Rev()
			if _, err := wB.Resync(snap, Meta{Author: "x"}, chainOf(s), DefaultBrake, nil); !errors.Is(err, ErrResyncSource) {
				t.Fatalf("err %v", err)
			}
			after, _ := fsB.Raw("/etc/cluster.json")
			if string(before) != string(after) || s.View().Rev() != head {
				t.Fatal("a refused resync changed something")
			}
			_ = dB
		})
	}
}

func TestResync_BrakeStopsForAPerson(t *testing.T) {
	b := map[string]any{"log_level": "warn", "n": 1}
	for i := range 12 {
		b[fmt.Sprintf("extra%02d", i)] = i
	}
	fsB := faultfs.New(3)
	s, _, wB, dA, _, _ := stuckPair(t, b, fsB)
	snap, _ := Export(dA, chainOf(s))
	before, _ := fsB.Raw("/etc/cluster.json")
	head := s.View().Rev()
	res, err := wB.Resync(snap, Meta{Author: "x"}, chainOf(s), DefaultBrake, nil)
	if !errors.Is(err, ErrResyncBrake) || len(res.Changed) != 13 {
		t.Fatalf("brake: %+v %v", res, err)
	}
	after, _ := fsB.Raw("/etc/cluster.json")
	if string(before) != string(after) || s.View().Rev() != head {
		t.Fatal("a braked resync changed something")
	}
	if _, err := wB.Resync(snap, Meta{Author: "admin"}, chainOf(s), nil, nil); err != nil {
		t.Fatalf("a person's decision (no brake) goes through: %v", err)
	}
}

func TestDefaultBrake(t *testing.T) {
	for _, tt := range []struct {
		changed, total int
		ok             bool
	}{{0, 0, true}, {1, 1, true}, {10, 100, true}, {11, 1000, false}, {3, 20, false}, {2, 20, true}} {
		if got := DefaultBrake(tt.changed, tt.total); got != tt.ok {
			t.Errorf("DefaultBrake(%d, %d) = %v", tt.changed, tt.total, got)
		}
	}
}

func TestResync_CrashAtEveryStepLeavesOneOfTheTwoStates(t *testing.T) {
	probe := faultfs.New(3)
	s0, _, wB0, dA0, _, _ := stuckPair(t, map[string]any{"log_level": "warn", "n": 1}, probe)
	snap0, _ := Export(dA0, chainOf(s0))
	start := probe.Ops()
	if _, err := wB0.Resync(snap0, Meta{Author: "x"}, chainOf(s0), DefaultBrake, nil); err != nil {
		t.Fatal(err)
	}
	steps := probe.Ops() - start
	for crashAt := 1; crashAt <= steps; crashAt++ {
		for _, torn := range []bool{false, true} {
			t.Run(fmt.Sprintf("op%d/torn=%v", crashAt, torn), func(t *testing.T) {
				fsB := faultfs.New(int64(crashAt))
				s, _, _, dA, _, rev := stuckPair(t, map[string]any{"log_level": "warn", "n": 1}, fsB)
				snap, _ := Export(dA, chainOf(s))
				fsB.SetCrashAt(fsB.Ops()+crashAt, torn)
				_, _ = NewWriter(New(s.Commit), docOn(fsB), s.View).Resync(snap, Meta{Author: "x"}, chainOf(s), DefaultBrake, nil)
				fsB.Crash()
				d := docOn(fsB)
				tree, at, _, err := d.Load()
				if err != nil {
					t.Fatalf("after the crash: %v", err)
				}
				switch at {
				case 0:
					if tree.(map[string]any)["log_level"] != "warn" {
						t.Fatalf("old position with new content: %v", tree)
					}
					if _, err := NewWriter(New(s.Commit), d, s.View).Resync(snap, Meta{Author: "x"}, chainOf(s), DefaultBrake, nil); err != nil {
						t.Fatalf("the resync repeats after the crash: %v", err)
					}
				case rev:
					if tree.(map[string]any)["log_level"] != "debug" {
						t.Fatalf("new position with old content: %v", tree)
					}
				default:
					t.Fatalf("revision %d", at)
				}
				if _, _, err := NewWriter(New(s.Commit), d, s.View).Sync(); err != nil {
					t.Fatalf("follows the journal: %v", err)
				}
			})
		}
	}
}

func TestAppendKept_OnlyConflictLogs(t *testing.T) {
	w, _ := writerOn(t)
	if _, err := w.AppendKept(Meta{Author: "x"}, []Entry{set("log_level", `"info"`, `"debug"`)}); !errors.Is(err, ErrEntry) {
		t.Fatalf("a real change through AppendKept: %v", err)
	}
	e := set("log_level", `"info"`, `"debug"`)
	e.Doc = ConflictDoc("cluster")
	if rev, err := w.AppendKept(Meta{Author: "x"}, []Entry{e}); err != nil || rev == 0 {
		t.Fatalf("a conflict-log entry: %d %v", rev, err)
	}
}

func TestCountItems_CountsEveryValueNotOnlyTheTopLevel(t *testing.T) {
	tree := map[string]any{"a": "x", "b": map[string]any{"c": 1.0, "d": map[string]any{"e": true}}, "f": []any{1.0, 2.0}}
	if n := countItems(tree); n != 4 {
		t.Fatalf("items = %d, want 4", n)
	}
	if n := countItems(map[string]any{}); n != 0 {
		t.Fatalf("empty = %d", n)
	}
}
