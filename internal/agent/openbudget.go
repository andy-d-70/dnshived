// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"sync"
	"time"
)

// A reconcile pass must stay short: the loop that calls it renews the scope leases between two passes, so a pass
// that opens hundreds of scopes lets the leases of the scopes already served run out. New opens are started for
// openBudget; the rest wait for the next pass. Closing is never put off.
const (
	openBudget = 3 * time.Second
	// slowPass is when a pass is reported with where its time went.
	slowPass = 5 * time.Second

	reasonOpenDeferred = "waiting for its turn to open: many scopes are being opened"
)

// openWithinBudget applies every decision to keep a scope open and as many new opens as can be started within the
// budget. It returns the scopes whose open was put off.
func openWithinBudget(decisions []gateDecision, budget time.Duration, apply func(gateDecision)) map[string]bool {
	deadline := time.Now().Add(budget)
	var mu sync.Mutex
	deferred := map[string]bool{}
	runConcurrent(decisions, maxConcurrentGateOps, func(d gateDecision) {
		if !d.wasServing && d.desired.Serve && time.Now().After(deadline) {
			mu.Lock()
			deferred[d.scope] = true
			mu.Unlock()
			return
		}
		apply(d)
	})
	return deferred
}

// recordOpened marks a scope served as soon as its gate is open, so that its witness token is renewed while the
// pass is still working on others.
func (a *Agent) recordOpened(r gateResult) {
	if r.kind != gateOpen || !r.opened {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.scopeConfig(r.scope); ok {
		a.serving[r.scope] = true
	}
}
