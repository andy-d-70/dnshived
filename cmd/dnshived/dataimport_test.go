// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/datadb"
)

func newImporter(d *dataCluster, blocked *string) *dataImport {
	j := d.leader.j
	return &dataImport{
		config: func() *config.Cluster {
			c := j.liveConfig()
			cp := *c
			cp.PSK, cp.Role, cp.BackupPassword = testPSK, j.liveConfig().Role, "a backup password"
			return &cp
		},
		journal: func() *cfgJournalRuntime { return j },
		now:     time.Now,
		blocker: func() string { return *blocked },
		start:   func() { d.t.Fatal("the journal already runs") },
	}
}

func TestDataImport_WaitsThenMovesOnceAndReportsIt(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	blocked := "waiting for core-2"
	imp := newImporter(d, &blocked)

	imp.step()
	if s := imp.status(); s.Phase != importWaiting || s.Reason != blocked || s.Entries == 0 || s.Seconds <= 0 {
		t.Fatalf("while a core is missing: %+v", s)
	}
	d.settle(datadb.Files)

	blocked = ""
	imp.step()
	d.settle(datadb.Database)
	s := imp.status()
	if s.Phase != importDone || s.Entries == 0 {
		t.Fatalf("after the move: %+v", s)
	}
	d.change(func(c *config.Cluster) { c.LogLevel = "debug" })
	if got := imp.status(); got.Phase != importDone {
		t.Fatalf("a later change must keep the notice: %+v", got)
	}
	if err := imp.dismiss(); err != nil {
		t.Fatal(err)
	}
	if got := imp.status(); got.Phase != "" {
		t.Fatalf("after dismissing: %+v", got)
	}
}

func TestDataImport_GoingBackToFilesIsNotUndone(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	blocked := ""
	imp := newImporter(d, &blocked)
	imp.step()
	d.settle(datadb.Database)
	if err := d.leader.j.backToFiles("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Files)
	imp.step()
	d.settle(datadb.Files)
	if s := imp.status(); s.Phase != "" {
		t.Fatalf("after going back: %+v", s)
	}
}

func TestDataImport_AFailedCheckWaitsForARetry(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	odd := follower(d.cores)
	cfg, err := config.Load(odd.j.path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.LogLevel = "error"
	if err := config.Save(odd.j.path, cfg); err != nil {
		t.Fatal(err)
	}
	blocked := ""
	imp := newImporter(d, &blocked)
	imp.step()
	s := imp.status()
	if s.Phase != importFailed || s.Reason == "" {
		t.Fatalf("a differing core: %+v", s)
	}
	imp.notAgain = time.Time{}
	rev := datadb.StateRev(d.leader.j.store.View())
	imp.step()
	if datadb.StateRev(d.leader.j.store.View()) != rev {
		t.Fatal("a failed move was repeated without being asked")
	}
	cfg.LogLevel = "info"
	if err := config.Save(odd.j.path, cfg); err != nil {
		t.Fatal(err)
	}
	if err := imp.retry(); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
}

func TestUpgradeNote(t *testing.T) {
	cfg := &config.Cluster{Role: "core-1", PSK: testPSK, DataDir: t.TempDir()}
	note := upgradeNoteFor(cfg)
	if !strings.Contains(note, "takes about 1 s for ") || !strings.Contains(note, "your files stay in use") {
		t.Fatalf("note: %q", note)
	}
	cfg.PSK = ""
	if got := upgradeNoteFor(cfg); got != "" {
		t.Fatalf("a single node without a cluster key keeps its files: %q", got)
	}
	if got := groupDigits(1234567); got != "1,234,567" {
		t.Fatalf("grouping: %s", got)
	}
}
