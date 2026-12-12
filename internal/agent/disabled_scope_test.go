// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"dnshived/internal/fsm"
	"dnshived/internal/lease"
)

func TestScopeServeAllowed_DisabledScopeIsNeverServed(t *testing.T) {
	for _, serving := range []bool{false, true} {
		in := validInputs()
		in.CurrentlyServing = serving
		in.Disabled = true
		allowed, reason := scopeServeAllowed(in)
		if allowed || !strings.Contains(reason, "disabled") {
			t.Errorf("serving=%v: allowed=%v reason=%q, want refused as disabled", serving, allowed, reason)
		}
	}
}

func TestBuildAuthority_TakesDisabledFromTheScope(t *testing.T) {
	path, _ := startFakeRelayGate(t)
	a := newRelayGateAgent(t, path)
	if a.buildAuthority("office", ReconcileInputs{}, false).Disabled {
		t.Fatal("an enabled scope was reported disabled")
	}
	sc, _ := a.scopeConfig("office")
	sc.DNSMasqDisabled = true
	scopes := a.allScopes()
	scopes["office"] = sc
	a.publishScopes(scopes)
	if !a.buildAuthority("office", ReconcileInputs{}, false).Disabled {
		t.Fatal("a disabled scope was not reported disabled")
	}
}

// The steps Reconcile runs for one scope: predicate, anti-flap, apply.
func decideAndApply(a *Agent, in ReconcileInputs, wasServing bool) gateResult {
	allowed, reason := scopeServeAllowed(a.buildAuthority("office", in, wasServing))
	desired, _, _ := EvaluateAntiFlap(time.Unix(in.Now, 0), allowed, reason, wasServing, nil, false, true, false,
		time.Minute, time.Second, time.Minute)
	return a.ApplyDesiredAuthority("office", wasServing, desired)
}

func TestDisabledScope_NoTokenNoGateAndAServedOneIsClosed(t *testing.T) {
	path, fake := startFakeRelayGate(t)
	a := newRelayGateAgent(t, path)
	now := time.Now().Unix()
	in := ReconcileInputs{
		State:       fsm.StateStable,
		OwnedScopes: []string{"office"},
		HeldLeases:  map[string]lease.Lease{"office": {ExpiresAt: now + 100}},
		Now:         now,
	}
	a.tokenRaw["office"] = map[string]json.RawMessage{"core-2": json.RawMessage(`{"scope":"office","arbiter":"core-2"}`)}
	a.witness["office"] = WitnessState{Held: true, ExpiresAt: now + 100}
	if err := a.authorizeRelay("office"); err != nil {
		t.Fatal(err)
	}

	sc, _ := a.scopeConfig("office")
	sc.DNSMasqDisabled = true
	scopes := a.allScopes()
	scopes["office"] = sc
	a.publishScopes(scopes)

	if r := decideAndApply(a, in, true); r.kind != gateClose {
		t.Fatalf("a served scope that was disabled: result %v (%s), want close", r.kind, r.reason)
	}
	if got := fake.seen(); got[len(got)-1] != "revoke" {
		t.Fatalf("relay saw %v, want the scope revoked", got)
	}
	if a.witnessFor("office").Held {
		t.Fatal("the token of the closed scope is still held")
	}

	before := len(fake.seen())
	if r := decideAndApply(a, in, false); r.kind != gateClose {
		t.Fatalf("a disabled scope that is not served: result %v (%s), want close", r.kind, r.reason)
	}
	if got := fake.seen(); len(got) != before {
		t.Fatalf("relay was contacted again for a disabled scope: %v", got[before:])
	}
}
