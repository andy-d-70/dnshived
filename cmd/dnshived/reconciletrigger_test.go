// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"testing"
	"time"
)

type triggerHarness struct {
	tick             chan time.Time
	dropped, applied chan struct{}
	changed          chan struct{}
	passes           chan string
}

func startTriggers(t *testing.T) *triggerHarness {
	t.Helper()
	h := &triggerHarness{tick: make(chan time.Time), dropped: make(chan struct{}, 1), applied: make(chan struct{}, 1),
		changed: make(chan struct{}), passes: make(chan string, 16)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runReconcileTriggers(ctx, h.tick, h.dropped, h.applied,
			func() <-chan struct{} { return h.changed }, func(reason string) { h.passes <- reason })
	}()
	t.Cleanup(func() { cancel(); <-done })
	return h
}

func (h *triggerHarness) expect(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-h.passes:
		if got != want {
			t.Fatalf("pass for %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("no pass for %q", want)
	}
}

func TestReconcileTriggers(t *testing.T) {
	cases := []struct {
		name string
		fire func(*triggerHarness)
		want string
	}{
		{"timer", func(h *triggerHarness) { h.tick <- time.Now() }, "timer"},
		{"scope released", func(h *triggerHarness) { h.dropped <- struct{}{} }, "scope released"},
		{"configuration applied", func(h *triggerHarness) { h.applied <- struct{}{} }, "configuration applied"},
		{"peer change", func(h *triggerHarness) { h.changed <- struct{}{} }, "peer reachability change"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := startTriggers(t)
			c.fire(h)
			h.expect(t, c.want)
		})
	}
}

func TestReconcileTriggers_ApplyRightAfterAPassIsNotLost(t *testing.T) {
	h := startTriggers(t)
	h.applied <- struct{}{}
	h.expect(t, "configuration applied")
	h.applied <- struct{}{}
	h.expect(t, "configuration applied")
}

func TestReconcileTriggers_AReleaseDoesNotDelayAnApply(t *testing.T) {
	h := startTriggers(t)
	h.dropped <- struct{}{}
	h.expect(t, "scope released")
	start := time.Now()
	h.applied <- struct{}{}
	h.expect(t, "configuration applied")
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("the pass for the new configuration came after %s", took)
	}
}

func TestSignalConfigApplied_NeverBlocks(t *testing.T) {
	for range 3 {
		signalConfigApplied()
	}
	select {
	case <-configApplied:
	default:
		t.Fatal("no signal pending")
	}
}
