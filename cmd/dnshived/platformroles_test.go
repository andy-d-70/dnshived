// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"reflect"
	"testing"
	"time"

	"dnshived/internal/config"
)

func TestRoleEntry(t *testing.T) {
	p := &config.Platform{Mgmt: "ens18", MgmtOverrides: map[string]string{"core-3": "eth0"}, WorkerOverrides: map[string]map[string]string{"core-3": {"ens19": "eth1"}}}
	if got := roleEntry(p, "core-1"); len(got) != 0 {
		t.Fatalf("role without overrides: %v", got)
	}
	want := map[string]any{"mgmt": "eth0", "workers": map[string]any{"ens19": "eth1"}}
	if got := roleEntry(p, "core-3"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestWithPeerRoles(t *testing.T) {
	p := &config.Platform{Mgmt: "ens18", MgmtOverrides: map[string]string{"core-1": "eth0", "core-2": "own"}}
	doc := map[string]any{
		"core-1": map[string]any{},
		"core-2": map[string]any{"mgmt": "never-taken"},
		"core-3": map[string]any{"mgmt": "eth0", "workers": map[string]any{"ens19": "eth1", "ens20": "eth2"}},
	}
	next, changed := withPeerRoles(p, "core-2", doc)
	if !reflect.DeepEqual(changed, []string{"core-1", "core-3"}) {
		t.Fatalf("changed %v", changed)
	}
	if !reflect.DeepEqual(next.MgmtOverrides, map[string]string{"core-2": "own", "core-3": "eth0"}) {
		t.Fatalf("mgmt %v", next.MgmtOverrides)
	}
	if !reflect.DeepEqual(next.WorkerOverrides, map[string]map[string]string{"core-3": {"ens19": "eth1", "ens20": "eth2"}}) {
		t.Fatalf("workers %v", next.WorkerOverrides)
	}
	if p.MgmtOverrides["core-1"] != "eth0" {
		t.Fatal("the input platform was changed")
	}
	if _, again := withPeerRoles(next, "core-2", doc); len(again) != 0 {
		t.Fatalf("second pass changed %v", again)
	}
	if _, none := withPeerRoles(p, "core-2", map[string]any{}); len(none) != 0 {
		t.Fatalf("roles absent from the document must stay: %v", none)
	}
}

func TestPlatformRoles_EveryCoreEndsWithTheOwnersNames(t *testing.T) {
	cores := threeCores(t)
	set := map[string]*config.Platform{
		config.RoleCore1: {Mgmt: "ens18", Workers: []string{"ens19", "ens20"}},
		config.RoleCore2: {Mgmt: "ens18", Workers: []string{"ens19", "ens20"}, MgmtOverrides: map[string]string{"core-1": "eth0"}},
		config.RoleCore3: {Mgmt: "ens18", Workers: []string{"ens19", "ens20"}, MgmtOverrides: map[string]string{"core-1": "eth0", "core-3": "eth0"},
			WorkerOverrides: map[string]map[string]string{"core-3": {"ens19": "eth1", "ens20": "eth2"}}},
	}
	for _, c := range cores {
		path := c.j.path
		c.j.liveConfig = func() *config.Cluster { cfg, _ := config.Load(path); return cfg }
		cur, err := config.Load(c.j.path)
		if err != nil {
			t.Fatal(err)
		}
		cur.Platform = set[cur.Role]
		if err := config.Save(c.j.path, cur); err != nil {
			t.Fatal(err)
		}
	}
	want := &config.Platform{Mgmt: "ens18", Workers: []string{"ens19", "ens20"}, MgmtOverrides: map[string]string{"core-3": "eth0"},
		WorkerOverrides: map[string]map[string]string{"core-3": {"ens19": "eth1", "ens20": "eth2"}}}
	deadline := time.Now().Add(20 * time.Second)
	for {
		done := true
		for _, c := range cores {
			cfgWriteMu.Lock()
			c.j.seenRev = 0
			if _, err := c.j.syncLocked(); err == nil {
				c.j.platformTried = time.Time{}
				c.j.syncPlatformRolesLocked(time.Now())
			}
			cfgWriteMu.Unlock()
			got, _ := config.Load(c.j.path)
			if !reflect.DeepEqual(got.Platform, want) {
				done = false
			}
		}
		if done {
			return
		}
		if time.Now().After(deadline) {
			for _, c := range cores {
				got, _ := config.Load(c.j.path)
				t.Logf("%s: %+v", got.Role, *got.Platform)
			}
			t.Fatal("the cores never agreed on the interface names")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
