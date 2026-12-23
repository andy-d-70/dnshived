// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"testing"
	"time"

	"dnshived/internal/backup"
	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/devices"
)

func shelved(host, mac, ip string) config.Reservation {
	return config.Reservation{ID: config.NewReservationID(), MAC: mac, IP: ip, Hostname: host}
}

func (d *dataCluster) step(c *testCore, ready bool) {
	d.t.Helper()
	if err := c.j.deviceStep(func() bool { return ready }); err != nil {
		d.t.Fatal(err)
	}
}

func (d *dataCluster) shelfOn(c *testCore, want int) []devices.Device {
	d.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		list, err := devices.List(c.j.store.View())
		if err != nil {
			d.t.Fatal(err)
		}
		if len(list) == want {
			return list
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("%d devices, want %d", len(list), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (d *dataCluster) leaderShelf() []config.Reservation {
	d.t.Helper()
	c, err := config.Load(d.leader.j.path)
	if err != nil {
		d.t.Fatal(err)
	}
	return c.Shelf()
}

func TestDevices_ShelfMovesOnceAllCoresAreReadyAndStaysInRows(t *testing.T) {
	d := newDataCluster(t)
	one := shelved("one", "02:00:00:00:00:01", "10.0.0.11")
	d.change(func(c *config.Cluster) { c.ReservationShelf = []config.Reservation{one} })
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)

	d.step(d.leader, false)
	if moved, _ := devices.Moved(d.leader.j.store.View()); moved || len(d.leaderShelf()) != 1 {
		t.Fatal("nothing may move while a core is too old")
	}
	d.step(d.leader, true)
	list := d.shelfOn(d.leader, 1)
	if !devices.Same(list[0].Reservation, one) {
		t.Fatalf("moved entry differs: %+v", list[0].Reservation)
	}
	if got := d.leaderShelf(); len(got) != 0 {
		t.Fatalf("the configuration still holds %v", got)
	}
	d.settle(datadb.Database)
	d.rowsEqualFiles()
	for _, c := range d.cores {
		d.shelfOn(c, 1)
	}

	// A write from a follower is ordered by the leader.
	var follower *testCore
	for _, c := range d.cores {
		if c != d.leader {
			follower = c
		}
	}
	two := shelved("two", "02:00:00:00:00:02", "10.0.0.12")
	began := time.Now()
	ans, err := follower.j.writeDevices(devices.Request{Author: "ann", Puts: []devices.Put{{Res: two}}})
	if took := time.Since(began); took > time.Second {
		t.Fatalf("the follower's write took %v", took)
	}
	if err != nil || ans.Done != 1 {
		t.Fatalf("follower write: %+v %v", ans, err)
	}
	// What the follower answered for is what it reads next: the web page is built from this core.
	if list, err := devices.List(follower.j.store.View()); err != nil || len(list) != 2 {
		t.Fatalf("the follower does not show its own write yet: %d entries, %v", len(list), err)
	}
	d.shelfOn(d.leader, 2)

	// An older backup restored into the configuration does not replace what is on the shelf.
	old := one
	old.Hostname = "other"
	d.change(func(c *config.Cluster) { c.ReservationShelf = []config.Reservation{old} })
	d.step(d.leader, true)
	list = d.shelfOn(d.leader, 2)
	if list[0].Reservation.Hostname != "one" || len(d.leaderShelf()) != 0 {
		t.Fatalf("first must win: %+v, config %v", list[0].Reservation, d.leaderShelf())
	}
}

// A backup of a moved shelf restores the same devices on an empty cluster.
func TestDevices_RestoreDrill(t *testing.T) {
	one := shelved("one", "02:00:00:00:00:01", "10.0.0.11")
	first := newDataCluster(t)
	first.change(func(c *config.Cluster) { c.ReservationShelf = []config.Reservation{one} })
	if err := first.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	first.settle(datadb.Database)
	first.step(first.leader, true)
	cfg, err := config.Load(first.leader.j.path)
	if err != nil {
		t.Fatal(err)
	}
	payload := backup.Payload{Cluster: *cfg}
	payload.Cluster.ReservationShelf = first.leader.j.shelfForBackup(cfg)
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var restored backup.Payload
	if err := json.Unmarshal(b, &restored); err != nil {
		t.Fatal(err)
	}

	empty := newDataCluster(t)
	empty.change(func(c *config.Cluster) { c.ReservationShelf = restored.ReservationShelf })
	if err := empty.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	empty.settle(datadb.Database)
	empty.step(empty.leader, true)
	list := empty.shelfOn(empty.leader, 1)
	if !devices.Same(list[0].Reservation, one) {
		t.Fatalf("restored %+v", list[0].Reservation)
	}
}
