// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"dnshived/internal/config"
)

func TestOpenWithinBudget_PassStaysShortAndTheRestWaits(t *testing.T) {
	t.Parallel()
	var decisions []gateDecision
	for i := range 400 {
		decisions = append(decisions, gateDecision{scope: fmt.Sprintf("new%03d", i), desired: DesiredAuthority{Serve: true}})
	}
	for i := range 20 {
		decisions = append(decisions, gateDecision{scope: fmt.Sprintf("old%02d", i), wasServing: true, desired: DesiredAuthority{Serve: true}})
	}
	var opened, kept atomic.Int32
	start := time.Now()
	deferred := openWithinBudget(decisions, 300*time.Millisecond, func(d gateDecision) {
		if d.wasServing {
			kept.Add(1)
			return
		}
		time.Sleep(50 * time.Millisecond) // a token from three cores and the relay
		opened.Add(1)
	})
	took := time.Since(start)
	if took > 700*time.Millisecond {
		t.Errorf("the pass took %v; opening all 400 would take 1.25 s", took)
	}
	if kept.Load() != 20 {
		t.Errorf("%d of 20 served scopes were handled: they are never put off", kept.Load())
	}
	if n := int(opened.Load()); n == 0 || n+len(deferred) != 400 {
		t.Errorf("opened %d, deferred %d, want them to add up to 400", n, len(deferred))
	}
}

// Opened scopes must be renewed while the pass is still running, so they are recorded at once; nothing else is.
func TestRecordOpened(t *testing.T) {
	t.Parallel()
	a := &Agent{serving: map[string]bool{}}
	a.publishScopes(map[string]config.ScopeConfig{"a": {}, "b": {}})
	a.recordOpened(gateResult{scope: "a", kind: gateOpen, opened: true})
	a.recordOpened(gateResult{scope: "b", kind: gateOpen, opened: false})
	a.recordOpened(gateResult{scope: "gone", kind: gateOpen, opened: true})
	a.recordOpened(gateResult{scope: "b", kind: gateClose, opened: false})
	if !a.serving["a"] || len(a.serving) != 1 {
		t.Errorf("serving = %v", a.serving)
	}
}
