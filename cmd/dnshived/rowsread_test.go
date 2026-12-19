// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/datastore"
	"dnshived/internal/dnsstore"
)

func databaseCluster(t *testing.T) *dataCluster {
	t.Helper()
	d := newDataCluster(t)
	d.settle(datadb.Files)
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	return d
}

// officeScope is a scope with a node address, which each core keeps for itself.
func officeScope(c *config.Cluster) {
	c.Scopes = map[string]config.ScopeConfig{"office": {
		Parent: c.Platform.Workers[0], VLANID: 10, VRRPID: 10, PreferredWorker: config.RoleCore1,
		VIP: "10.1.0.1/24", NodeIP: "10.1.0.2/24", Gateway: "10.1.0.254",
		DHCPRange: [2]string{"10.1.0.100", "10.1.0.200"},
	}}
}

// What a core holds in memory is what its files say, and both agree with the database.
func (d *dataCluster) heldEqualsFiles() {
	d.t.Helper()
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	for _, c := range d.cores {
		held, err := datastore.Load(c.j.path)
		if err != nil {
			d.t.Fatal(err)
		}
		file, err := config.Load(c.j.path)
		if err != nil {
			d.t.Fatal(err)
		}
		a, _ := json.Marshal(held)
		b, _ := json.Marshal(file)
		if string(a) != string(b) {
			d.t.Fatalf("%s: held differs from the files:\n%s\n%s", file.Role, a, b)
		}
	}
}

func TestKept_ChangesOnEveryCoreAreHeldAsWritten(t *testing.T) {
	d := databaseCluster(t)
	d.change(officeScope)
	d.settle(datadb.Database)
	d.heldEqualsFiles()
	d.change(func(c *config.Cluster) { c.LogLevel = "debug" })
	d.settle(datadb.Database)
	d.heldEqualsFiles()
	d.rowsEqualFiles()
}

func TestKept_ThePeriodicComparisonRepairsFromTheRows(t *testing.T) {
	d := databaseCluster(t)
	j := d.leader.j
	file, err := config.Load(j.path)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := cfgjournal.Replicated(file)
	if err != nil {
		t.Fatal(err)
	}
	tree.(map[string]any)["log_level"] = "debug"
	ops, err := datadb.Changes(j.store.View(), tree)
	if err != nil {
		t.Fatal(err)
	}
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	if err := j.commitOps(ops, "test"); err != nil {
		t.Fatal(err)
	}
	j.dataVerified = time.Time{}
	if _, err := j.syncLocked(); err != nil {
		t.Fatal(err)
	}
	got, err := datastore.Load(j.path)
	if err != nil {
		t.Fatal(err)
	}
	if got.LogLevel != "debug" {
		t.Fatalf("the database must win: %q", got.LogLevel)
	}
	if kept, _ := filepath.Glob(filepath.Join(j.dataDir, "overridden-config-*.json")); len(kept) == 0 {
		t.Fatal("the replaced content must be kept")
	}
}

func TestRowsRead_DocumentsComeFromTheirRowsOnlyWhenCurrent(t *testing.T) {
	d := databaseCluster(t)
	d.fillDocRows()
	d.saveTemplates("one")
	read := func() string {
		cfgWriteMu.Lock()
		defer cfgWriteMu.Unlock()
		tree, _, err := d.leader.j.readDocLocked(templatesDoc, d.leader.j.templatesDoc)
		if err != nil {
			t.Fatal(err)
		}
		s, err := datadb.Sum(tree)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := read()
	if !d.leader.j.rowsProven[templatesDoc] {
		t.Fatal("current rows that agree are read")
	}
	w := d.leader.j.templatesWriter
	extra := w.Extra
	w.Extra = func(any) ([]dnsstore.Op, error) { return nil, nil }
	d.saveTemplates("two")
	w.Extra = extra
	if read() == first || d.leader.j.rowsProven[templatesDoc] {
		t.Fatal("rows that lack a change must not be read")
	}
}
