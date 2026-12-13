// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"dnshived/internal/activation"
	"dnshived/internal/config"
	"dnshived/internal/relaygate"
)

func readyInputs() cutoverInputs {
	return cutoverInputs{versions: activation.Result{Active: true}, storeOn: true, storeOK: true, importAt: true, serving: true,
		shadow: &relaygate.ShadowView{Compared: 40, Streak: cutoverMinStreak}}
}

func TestDecideCutover(t *testing.T) {
	if rep := decideCutover("office", "core-1", readyInputs()); !rep.Ready || len(rep.Checks) != 6 {
		t.Fatalf("all checks pass: %+v", rep)
	}
	for name, mutate := range map[string]func(*cutoverInputs){
		"conversion": func(in *cutoverInputs) { in.conversion = "custom DHCP option" },
		"versions": func(in *cutoverInputs) {
			in.versions = activation.Result{Required: "x", Blocking: []activation.Blocker{{Name: "core-2", Reason: "old"}}}
		},
		"lease_store": func(in *cutoverInputs) { in.storeOn = false },
		"import":      func(in *cutoverInputs) { in.importErr = "commit failed" },
		"serving":     func(in *cutoverInputs) { in.serving = false },
		"shadow":      func(in *cutoverInputs) { in.shadow.Streak = cutoverMinStreak - 1 },
	} {
		in := readyInputs()
		in.shadow = &relaygate.ShadowView{Streak: cutoverMinStreak}
		mutate(&in)
		rep := decideCutover("office", "core-1", in)
		if rep.Ready || !strings.Contains(failedChecks(rep), name) {
			t.Errorf("%s: %+v", name, rep)
		}
	}
	in := readyInputs()
	in.shadow, in.shadowErr = nil, ""
	if rep := decideCutover("office", "core-1", in); rep.Ready {
		t.Fatal("no comparison yet is not ready")
	}
}

func TestSwitchedOn(t *testing.T) {
	live := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {}, "b": {DHCPLocalServer: true}, "c": {DHCPLocalServer: true}}}
	next := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {DHCPLocalServer: true}, "b": {DHCPLocalServer: true}, "c": {}, "d": {DHCPLocalServer: true}}}
	if got := switchedOn(live, next); strings.Join(got, ",") != "a" {
		t.Fatalf("only an existing scope going off-to-on is a move: %v", got)
	}
	if got := addedOnServer(live, next); strings.Join(got, ",") != "d" {
		t.Fatalf("a new or restored scope with the own server: %v", got)
	}
}

// A removed scope that used the own server comes back without a comparison: no core serves it yet.
func TestCutoverGuard_RestoredScope(t *testing.T) {
	oldCfg, oldVersion, oldGuard := currentConfig.Load(), version, cutoverGuard
	t.Cleanup(func() { currentConfig.Store(oldCfg); version, cutoverGuard = oldVersion, oldGuard })
	currentConfig.Store(&config.Cluster{NodeID: "core-1", Role: config.RoleCore1})
	live := &config.Cluster{}
	next := &config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {DHCPLocalServer: true}}}
	cutoverGuard = newCutoverGuard(nil, nil, nil)

	version = activation.OwnDHCPVersion
	if err := checkCutover(live, next, false, "admin"); err != nil {
		t.Fatalf("restore refused: %v", err)
	}
	version = "0.9.8.10"
	if err := checkCutover(live, next, false, "admin"); err == nil || !strings.Contains(err.Error(), activation.OwnDHCPVersion) {
		t.Fatalf("an older core must still refuse it: %v", err)
	}
}

func TestCheckCutover(t *testing.T) {
	old, oldEv := cutoverGuard, cutoverEvent
	t.Cleanup(func() { cutoverGuard, cutoverEvent = old, oldEv })
	calls := 0
	cutoverGuard = func(_, _ *config.Cluster) error { calls++; return errors.New("shadow: 3 of 20") }
	var logged []string
	cutoverEvent = func(m string) { logged = append(logged, m) }
	live := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {DHCPLocalServer: true}}}
	off := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {}}}
	if err := checkCutover(live, off, false, "admin"); err != nil || calls != 0 {
		t.Fatalf("moving back is never refused: %v", err)
	}
	if err := checkCutover(off, live, false, "admin"); err == nil {
		t.Fatal("a failed check refuses the commit")
	}
	if err := checkCutover(off, live, true, "admin"); err != nil || len(logged) != 1 || !strings.Contains(logged[0], "admin") {
		t.Fatalf("a forced cutover passes and is logged: %v %v", err, logged)
	}
	cutoverGuard = nil
	if err := checkCutover(off, live, false, "admin"); err != nil {
		t.Fatal("without a guard (tests, tools) nothing is checked")
	}
}

func TestPendingCommit_CutoverGuard(t *testing.T) {
	old, oldEv := cutoverGuard, cutoverEvent
	t.Cleanup(func() { cutoverGuard, cutoverEvent = old, oldEv })
	cutoverGuard = func(_, _ *config.Cluster) error {
		return errors.New("shadow: 3 of 20 comparisons in a row agree so far")
	}
	cutoverEvent = func(string) {}
	path := writeBaseConfig(t)
	seed, _ := config.Load(path)
	seed.Scopes = map[string]config.ScopeConfig{"office": {Parent: "ens19", VLANID: 101, VRRPID: 51, PreferredWorker: config.RoleCore1}}
	if st, body := applyConfigUpdate(path, updFrom(*seed, "seed"), nil, nil, nil); st != http.StatusOK {
		t.Fatalf("seed: %d %v", st, body)
	}
	j := singleCoreJournal(t, path)
	stage := j.handlePendingStage(func() string { return j.dataDir })
	commit := j.handlePendingCommit(func() string { return j.dataDir })
	base, _ := config.Load(path)
	on := *base
	on.Scopes = map[string]config.ScopeConfig{"office": base.Scopes["office"]}
	sc := on.Scopes["office"]
	sc.DHCPLocalServer = true
	on.Scopes["office"] = sc
	if code, body := post(t, stage, stageRequest{Author: "ann", Changes: itemChanges(t, *base, on)}); code != http.StatusOK {
		t.Fatalf("stage: %d %s", code, body)
	}
	if code, body := post(t, commit, commitRequest{Author: "ann"}); code == http.StatusOK || !strings.Contains(body, "3 of 20") {
		t.Fatalf("a scope whose checks fail cannot move: %d %s", code, body)
	}
	if c, _ := config.Load(path); c.Scopes["office"].DHCPLocalServer {
		t.Fatal("the refused commit changed nothing")
	}
	if code, body := post(t, commit, commitRequest{Author: "ann", ForceCutover: true}); code != http.StatusOK {
		t.Fatalf("forced: %d %s", code, body)
	}
	if c, _ := config.Load(path); !c.Scopes["office"].DHCPLocalServer {
		t.Fatal("the forced commit moves the scope")
	}
}
