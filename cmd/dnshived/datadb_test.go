// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/dnsrepl"
)

type dataCluster struct {
	t      *testing.T
	cores  []*testCore
	leader *testCore
}

func newDataCluster(t *testing.T) *dataCluster {
	t.Helper()
	d := &dataCluster{t: t, cores: threeCores(t)}
	for _, c := range d.cores {
		j := c.j
		last, err := config.Load(j.path)
		if err != nil {
			t.Fatal(err)
		}
		j.liveConfig = func() *config.Cluster {
			cfg, err := config.Load(j.path)
			if err != nil {
				return last
			}
			last = cfg
			cfg.Peers = []string{"peer-a", "peer-b"}
			return cfg
		}
		if j.node.Role() == dnsrepl.Leader {
			d.leader = c
		}
	}
	d.change(func(c *config.Cluster) { c.LogLevel = "info" })
	return d
}

func (d *dataCluster) change(edit func(*config.Cluster)) {
	d.t.Helper()
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	before, err := config.Load(d.leader.j.path)
	if err != nil {
		d.t.Fatal(err)
	}
	after, err := config.Load(d.leader.j.path)
	if err != nil {
		d.t.Fatal(err)
	}
	edit(after)
	if err := d.leader.j.saveThroughJournal(before, after, "ann"); err != nil {
		d.t.Fatal(err)
	}
}

// settle syncs every core until all of them hold the same configuration and see the given state.
func (d *dataCluster) settle(state string) {
	d.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		sums, states := map[string]bool{}, map[string]bool{}
		for _, c := range d.cores {
			cfgWriteMu.Lock()
			_, err := c.j.syncLocked()
			cfgWriteMu.Unlock()
			sum, serr := c.j.fileSum()
			s, rerr := datadb.Read(c.j.store.View())
			if err != nil || serr != nil || rerr != nil {
				sum = errors.Join(err, serr, rerr).Error()
			}
			if dataSourceIsDatabase(c.j.dataDir) != (s.State == datadb.Database) {
				sum += " (source not recorded yet)"
			}
			sums[sum], states[s.State] = true, true
		}
		if len(sums) == 1 && len(states) == 1 && states[state] {
			return
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("not settled: documents %v, states %v", sums, states)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (d *dataCluster) rowsEqualFiles() {
	d.t.Helper()
	for _, c := range d.cores {
		_, rows, err := c.j.rowsDocument(c.j.store.View())
		if err != nil {
			d.t.Fatal(err)
		}
		file, err := c.j.fileSum()
		if err != nil || rows != file {
			d.t.Fatalf("%s: rows and file differ: %v", c.j.ownConfig().Role, err)
		}
	}
}

func TestDataMigration_ThereChangeBackAndAgain(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	d.rowsEqualFiles()
	for _, c := range d.cores {
		if !dataSourceIsDatabase(c.j.dataDir) {
			t.Fatal("every core must remember the source")
		}
	}

	d.change(func(c *config.Cluster) {
		c.LogLevel = "debug"
		c.LocalDomains = []config.LocalDomain{{Name: "lab.test", Records: []config.LocalDomainHost{{Host: "a", Type: "A", Value: "10.0.0.1"}, {Host: "b", Type: "A", Value: "10.0.0.2"}}}}
	})
	d.settle(datadb.Database)
	d.rowsEqualFiles()
	d.change(func(c *config.Cluster) { c.LocalDomains[0].Records = c.LocalDomains[0].Records[1:] })
	d.settle(datadb.Database)
	d.rowsEqualFiles()

	if err := d.leader.j.backToFiles("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Files)
	for _, c := range d.cores {
		if dataSourceIsDatabase(c.j.dataDir) {
			t.Fatal("the marker must be gone")
		}
		cfg, err := config.Load(c.j.path)
		if err != nil || cfg.LogLevel != "debug" || len(cfg.LocalDomains[0].Records) != 1 {
			t.Fatalf("files after the way back: %+v %v", cfg.LocalDomains, err)
		}
	}
	d.change(func(c *config.Cluster) { c.LogLevel = "warning" })
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	d.rowsEqualFiles()
}

func TestDataMigration_OnlyTheLeader(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	if err := follower(d.cores).j.migrate("ann"); !errors.Is(err, errNotLeader) {
		t.Fatalf("got %v", err)
	}
}

// A core whose files differ must stop the migration; nothing of its configuration may be replaced.
func TestDataMigration_ADifferingCoreStopsIt(t *testing.T) {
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
	if err := d.leader.j.migrate("ann"); err == nil || !strings.Contains(err.Error(), "verification") {
		t.Fatalf("got %v", err)
	}
	s, err := datadb.Read(d.leader.j.store.View())
	if err != nil || s.State != datadb.Files || s.Reason == "" {
		t.Fatalf("state %+v %v", s, err)
	}
	if cfg, err := config.Load(odd.j.path); err != nil || cfg.LogLevel != "error" {
		t.Fatalf("the differing core's file was replaced: %q %v", cfg.LogLevel, err)
	}
}

func TestDataMigration_AMissingCoreOrBackupStopsIt(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	d.leader.j.takeBackup = func(string) error { return errors.New("disk full") }
	if err := d.leader.j.migrate("ann"); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("got %v", err)
	}
	d.leader.j.takeBackup = nil
	follower(d.cores).srv.Close()
	if err := d.leader.j.migrate("ann"); err == nil {
		t.Fatal("a core that does not confirm must stop the migration")
	}
	if s, err := datadb.Read(d.leader.j.store.View()); err != nil || s.State != datadb.Files {
		t.Fatalf("state %+v %v", s, err)
	}
}

func TestDataMigration_AFileChangedOutsideIsKeptAndRewritten(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	odd := follower(d.cores)
	cfg, err := config.Load(odd.j.path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.LogLevel = "error"
	if err := config.Save(odd.j.path, cfg); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	d.rowsEqualFiles()
	if cfg, _ := config.Load(odd.j.path); cfg.LogLevel != "info" {
		t.Fatalf("level %q", cfg.LogLevel)
	}
	kept, err := filepath.Glob(filepath.Join(odd.j.dataDir, "overridden-config-*.json"))
	if err != nil || len(kept) != 1 {
		t.Fatalf("the replaced content must be kept: %v %v", kept, err)
	}
	d.change(func(c *config.Cluster) { c.LogLevel = "debug" })
	d.settle(datadb.Database)
}

// Changes written without rows (an older version) must never be undone from the rows.
func TestDataMigration_NewerFilesAreNeverReplacedByStaleRows(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	d.leader.j.writer.Extra = nil
	d.change(func(c *config.Cluster) { c.LogLevel = "debug" })
	d.settle(datadb.Files)
	for _, c := range d.cores {
		if cfg, err := config.Load(c.j.path); err != nil || cfg.LogLevel != "debug" {
			t.Fatalf("the newer value was lost: %q %v", cfg.LogLevel, err)
		}
	}
}

// The backup switch is shared, its password is this core's own: both are staged and committed together.
func TestConfigJournal_BackupsCanBeEnabled(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	c := d.leader
	own, err := config.Load(c.j.path)
	if err != nil {
		t.Fatal(err)
	}
	own.BackupPassword = "throwaway-test-password"
	enable := func(path string) []cfgjournal.Entry {
		live, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		base, err := cfgjournal.Replicated(live)
		if err != nil {
			t.Fatal(err)
		}
		live.BackupEnabled, live.BackupIntervalHours = true, 24
		next, err := cfgjournal.Replicated(live)
		if err != nil {
			t.Fatal(err)
		}
		changes, err := cfgjournal.FromChange(cfgJournalDoc, base, next, 0)
		if err != nil {
			t.Fatal(err)
		}
		return changes
	}
	post := func(h http.HandlerFunc, body any) {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b)))
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	dir := func() string { return c.j.dataDir }
	post(c.j.handlePendingStage(dir), stageRequest{Author: "ann", Changes: enable(c.j.path), Own: own})
	post(c.j.handlePendingCommit(dir), commitRequest{Author: "ann"})
	got, err := config.Load(c.j.path)
	if err != nil || !got.BackupEnabled || got.BackupPassword != own.BackupPassword {
		t.Fatalf("enabled=%v password set=%v %v", got.BackupEnabled, got.BackupPassword != "", err)
	}
}

// In the split layout an edit touches only one part file, not the manifest.
func TestDataMigration_AnEditedPartFileIsKeptAndRewritten(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	for _, c := range d.cores {
		if _, err := config.MigrateToSplit(c.j.path); err != nil {
			t.Fatal(err)
		}
	}
	d.change(func(c *config.Cluster) {
		c.LocalDomains = []config.LocalDomain{{Name: "lab.test", Records: []config.LocalDomainHost{{Host: "a", Type: "A", Value: "10.0.0.1"}}}}
	})
	d.settle(datadb.Files)
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	odd := follower(d.cores)
	_ = odd.j.ownConfig() // the daemon holds the configuration it loaded before the edit
	parts, err := filepath.Glob(filepath.Join(config.SplitDir(odd.j.path), "domains", "*.json"))
	if err != nil || len(parts) != 1 {
		t.Fatalf("part files: %v %v", parts, err)
	}
	b, err := os.ReadFile(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(parts[0], bytes.Replace(b, []byte("10.0.0.1"), []byte("10.0.0.9"), 1), 0o640); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	d.rowsEqualFiles()
	cfg, err := config.Load(odd.j.path)
	if err != nil || cfg.LocalDomains[0].Records[0].Value != "10.0.0.1" {
		t.Fatalf("not restored: %v", err)
	}
	kept, err := filepath.Glob(filepath.Join(odd.j.dataDir, "overridden-config-*.json"))
	if err != nil || len(kept) != 1 {
		t.Fatalf("the replaced content must be kept: %v %v", kept, err)
	}
	for _, c := range d.cores {
		other, err := config.Load(c.j.path)
		if err != nil || other.ConfigRevision != cfg.ConfigRevision {
			t.Fatalf("revisions differ after the restore: %d and %d (%v)", other.ConfigRevision, cfg.ConfigRevision, err)
		}
	}
}

func TestDataKeptCopiesAndActor(t *testing.T) {
	dir := t.TempDir()
	for i := range keptCopies + 5 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("overridden-config-20260101-%06d.json", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pruneKept(dir)
	left, err := filepath.Glob(filepath.Join(dir, "overridden-config-*.json"))
	if err != nil || len(left) != keptCopies || !strings.HasSuffix(left[0], "000005.json") {
		t.Fatalf("%d left, oldest %v, %v", len(left), left[0], err)
	}
	for actor, want := range map[string]bool{"ann": true, "Änne M.": true, "": false, "a\nforged line": false, strings.Repeat("a", 65): false} {
		if validActor(actor) != want {
			t.Errorf("validActor(%q) = %v", actor, !want)
		}
	}
}

func TestDataMigration_AMissingBackupDoesNotBlock(t *testing.T) {
	rep := migrationReport{Nodes: []migrationNode{{Role: "core-1", Checks: []migrationCheck{
		{ID: "backup", Status: checkFail, Detail: "there is no backup; take one"},
		{ID: "disk", Status: checkFail, Detail: "disk full"},
	}}}}
	if got := rep.blocking(); len(got) != 1 || got[0] != "core-1: disk full" {
		t.Fatalf("blocking = %v", got)
	}
}

func TestDataMigration_TheClusterShelfIsRows(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	d.rowsEqualFiles()
	for i := 0; i < 3; i++ {
		d.change(func(c *config.Cluster) {
			c.ReservationShelf = append(c.ReservationShelf, config.Reservation{MAC: "02:00:5e:00:00:b" + string(rune('0'+i)), IP: "172.16.0.1", Description: "n"})
			if i == 0 {
				c.ReservationShelf = append(c.ReservationShelf, config.Reservation{MAC: "02:00:5e:00:00:a1", IP: "10.20.30.31"}, config.Reservation{MAC: "02:00:5e:00:00:a2", IP: "10.20.30.32"})
			}
		})
		d.settle(datadb.Database)
		d.rowsEqualFiles()
	}
	d.change(func(c *config.Cluster) { c.ReservationShelf = c.ReservationShelf[1:] })
	d.settle(datadb.Database)
	d.rowsEqualFiles()
	for _, c := range d.cores {
		cfg, err := config.Load(c.j.path)
		if err != nil || len(cfg.ReservationShelf) != 4 {
			t.Fatalf("%d entries, %v", len(cfg.ReservationShelf), err)
		}
	}
}
