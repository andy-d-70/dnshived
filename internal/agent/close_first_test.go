// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/daemonstatus"
	"dnshived/internal/fsm"
)

// The plane refreshes of a pass can take long; a scope the operator disabled must not stay served meanwhile.
func TestReconcile_DisabledScopeClosesBeforeThePlaneRefresh(t *testing.T) {
	path, fake := startFakeRelayGate(t)
	a := newRelayGateAgent(t, path)
	a.stableSince, a.lastState = time.Unix(0, 0), fsm.StateStable
	a.ready["office"] = time.Now()
	a.serving["office"] = true
	a.tokenRaw["office"] = map[string]json.RawMessage{"core-2": json.RawMessage(`{"scope":"office","arbiter":"core-2"}`)}
	if err := a.authorizeRelay("office"); err != nil {
		t.Fatal(err)
	}
	sc := a.allScopes()["office"]
	sc.DNSMasqDisabled = true
	a.publishScopes(map[string]config.ScopeConfig{"office": sc})

	a.constructMu.Lock() // stands for a plane refresh that takes long
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.Reconcile(ReconcileInputs{State: fsm.StateStable, Now: time.Now().Unix()})
	}()
	closed := func() bool {
		a.mu.Lock()
		served := a.serving["office"]
		a.mu.Unlock()
		return slices.Contains(fake.seen(), "revoke") && !served
	}
	deadline := time.After(5 * time.Second)
	for !closed() {
		select {
		case <-deadline:
			a.constructMu.Unlock()
			<-done
			t.Fatalf("the gate was not closed while the pass was still refreshing (relay saw %v)", fake.seen())
		case <-time.After(10 * time.Millisecond):
		}
	}
	a.constructMu.Unlock()
	<-done
}

// With no answer from systemd at all, an apply waits instead of restarting what may well be running.
func TestUnitInTransition_UnknownStateWaits(t *testing.T) {
	a := &Agent{dataDir: t.TempDir()}
	a.unitsOnce.Do(func() {})
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
		return map[string]daemonstatus.Status{"u.service": {Unit: "u.service", Error: "systemctl show: signal: killed"}}
	})
	if !a.unitInTransition("u.service") {
		t.Error("an unknown state must make the apply wait")
	}
}
