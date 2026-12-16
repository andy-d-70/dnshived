// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"time"
)

const (
	triggerSettle  = 100 * time.Millisecond
	triggerSpacing = 750 * time.Millisecond
)

// configApplied asks for a desired-state pass: the running configuration was replaced.
var configApplied = make(chan struct{}, 1)

func signalConfigApplied() {
	select {
	case configApplied <- struct{}{}:
	default:
	}
}

// runReconcileTriggers runs one pass at a time, for whichever trigger fires, until ctx ends.
func runReconcileTriggers(ctx context.Context, tick <-chan time.Time, dropped, applied <-chan struct{}, changed func() <-chan struct{}, once func(reason string)) {
	var lastDropPass, lastApplyPass, lastEventFired time.Time
	// Set while a pass for a new configuration is due. A timer, not a sleep: a release must not wait behind it.
	var applyDue <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			once("timer")
		case <-applied:
			if applyDue == nil {
				applyDue = time.After(max(triggerSettle, triggerSpacing-time.Since(lastApplyPass)))
			}
		case <-applyDue:
			applyDue = nil
			lastApplyPass = time.Now()
			once("configuration applied")
		case <-dropped:
			// The releases of one close arrive close together; one pass takes them all.
			time.Sleep(triggerSettle)
			if wait := triggerSpacing - time.Since(lastDropPass); wait > 0 {
				time.Sleep(wait)
			}
			select {
			case <-dropped:
			default:
			}
			lastDropPass = time.Now()
			once("scope released")
		case <-changed():
			// Only the event-triggered path is debounced, against a flapping peer.
			if time.Since(lastEventFired) < triggerSpacing {
				continue
			}
			lastEventFired = time.Now()
			once("peer reachability change")
		}
	}
}
