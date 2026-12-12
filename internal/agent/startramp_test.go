// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/fsm"
)

func rampNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("s%03d", i)
	}
	return names
}

func TestStartRamp_FewScopesStartTogether(t *testing.T) {
	t.Parallel()
	r := &startRamp{}
	r.add(rampNames(config.ScopeStartAskFactor * config.DefaultScopeStartBatch))
	if r.queued() != 0 {
		t.Errorf("%d queued", r.queued())
	}
}

func TestStartRamp_ReleasesBatchByBatch(t *testing.T) {
	t.Parallel()
	r := &startRamp{batch: 10}
	r.add(rampNames(45))
	now := time.Unix(1000, 0)
	serving := map[string]bool{}
	yes := func(string) bool { return true }
	isServing := func(n string) bool { return serving[n] }
	step := func() int { r.step(now, yes, isServing, yes); return r.queued() }

	if left := step(); left != 35 || r.waits("s000") || !r.waits("s010") {
		t.Fatalf("first batch: %d left", left)
	}
	now = now.Add(2 * time.Second)
	if left := step(); left != 35 {
		t.Fatalf("nothing serves yet, but %d left", left)
	}
	for _, n := range rampNames(4) {
		serving[n] = true
	}
	if left := step(); left != 31 {
		t.Fatalf("four serve, so four more: %d left", left)
	}
	// A scope that never serves must not stall the queue.
	now = now.Add(rampStuck)
	if left := step(); left != 21 {
		t.Fatalf("after the stuck time: %d left", left)
	}
}

func TestStartRamp_OtherCoresScopesAndRemovedOnes(t *testing.T) {
	t.Parallel()
	r := &startRamp{batch: 10}
	r.add(rampNames(40))
	now := time.Unix(1000, 0)
	no := func(string) bool { return false }
	notGone := func(n string) bool { return !strings.HasSuffix(n, "9") }
	r.step(now, notGone, no, no)
	if r.queued() != 26 {
		t.Fatalf("removed scopes stay out: %d left", r.queued())
	}
	r.step(now.Add(rampNotOwned-time.Second), notGone, no, no)
	if r.queued() != 26 {
		t.Fatalf("too early: %d left", r.queued())
	}
	r.step(now.Add(rampNotOwned), notGone, no, no)
	if r.queued() != 16 {
		t.Fatalf("another core's scopes release the next batch: %d left", r.queued())
	}
}

func TestNewlyEnabled(t *testing.T) {
	t.Parallel()
	old := map[string]config.ScopeConfig{"on": {}, "off": {DNSMasqDisabled: true}, "stays-off": {DNSMasqDisabled: true}}
	next := map[string]config.ScopeConfig{"on": {}, "off": {}, "stays-off": {DNSMasqDisabled: true}, "new": {}, "new-off": {DNSMasqDisabled: true}}
	got := newlyEnabled(old, next)
	if len(got) != 2 {
		t.Errorf("newly enabled = %v, want off and new", got)
	}
}

func TestScopeServeAllowed_QueuedScopeWaitsButARunningOneStays(t *testing.T) {
	t.Parallel()
	in := AuthorityInputs{State: fsm.StateStable, OwnsScope: true, LeaseValid: true, LeaseExpiresAt: 1 << 40, StartQueued: true}
	if ok, reason := scopeServeAllowed(in); ok || !strings.Contains(reason, "start batch") {
		t.Errorf("queued: %v %q", ok, reason)
	}
	in.CurrentlyServing = true
	if ok, reason := scopeServeAllowed(in); !ok {
		t.Errorf("a serving scope must not be stopped by the queue: %q", reason)
	}
}

// A scope of a running batched start is unserved on purpose, on this core and on the others, whose queues are not
// exactly in step: no warning (it also feeds the notifications) and no ownership message until the start is over.
func TestStartRamp_ExpectedUnservedUntilTheStartIsOver(t *testing.T) {
	t.Parallel()
	r := &startRamp{batch: 10}
	r.add(rampNames(40))
	now := time.Unix(1000, 0)
	yes := func(string) bool { return true }
	serving := false
	isServing := func(string) bool { return serving }
	for i := range 4 {
		r.step(now.Add(time.Duration(i)*time.Second), yes, func(string) bool { return true }, yes)
	}
	if r.queued() != 0 || !r.expected("s000") || !r.expected("s039") || r.expected("other") {
		t.Fatalf("queued %d: released scopes stay expected while the start runs", r.queued())
	}
	serving = true
	done := now.Add(10 * time.Second)
	r.step(done, yes, isServing, yes)
	if !r.expected("s000") {
		t.Fatal("the other cores may still be a few batches behind")
	}
	r.step(done.Add(rampGrace), yes, isServing, yes)
	if r.expected("s000") {
		t.Fatal("after the grace an unserved scope is a fault again")
	}
}
