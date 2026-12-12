// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"slices"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/loglevel"
)

// When many scopes are switched on by one change, they start serving a batch at a time. Every core runs the same
// queue in name order; a core waits only for the scopes it owns.
const (
	// rampNotOwned: a released scope this core still does not own after this is another core's to start.
	rampNotOwned = 5 * time.Second
	// rampStuck: a released scope that does not serve within this no longer holds up the next batch.
	rampStuck = 30 * time.Second
	// rampGrace: how long after this core's last batch its scopes still count as starting, for the other cores.
	rampGrace = time.Minute
)

// startRamp has its own lock: it is read both with and without the agent's lock held, and never calls out while
// holding it except into the functions given to step.
type startRamp struct {
	mu       sync.Mutex
	batch    int
	queue    []string
	released map[string]time.Time
	// members are all scopes of the running start; idleSince is when this core's part of it finished.
	members   map[string]bool
	idleSince time.Time
}

func (r *startRamp) size() int {
	if r.batch > 0 {
		return r.batch
	}
	return config.DefaultScopeStartBatch
}

func (r *startRamp) setBatch(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.batch = n
}

// add queues the scopes, unless they are few enough to start together.
func (r *startRamp) add(names []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(names) <= config.ScopeStartAskFactor*r.size() && len(r.queue) == 0 {
		return
	}
	if r.members == nil {
		r.members = map[string]bool{}
	}
	for _, n := range names {
		r.members[n] = true
	}
	r.idleSince = time.Time{}
	r.queue = append(r.queue, names...)
	slices.Sort(r.queue)
	r.queue = slices.Compact(r.queue)
	loglevel.Infof("[AGENT:RAMP] %d scope(s) queued to start, %d at a time", len(r.queue), r.size())
}

// expected reports whether the scope belongs to a start that is still running, so that being unserved is no fault.
func (r *startRamp) expected(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.members[name]
}

// waits reports whether the scope is still queued.
func (r *startRamp) waits(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, found := slices.BinarySearch(r.queue, name)
	return found
}

func (r *startRamp) queued() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue)
}

// step releases the next scopes once enough of the released ones are settled. wanted drops scopes that were
// removed or disabled meanwhile.
func (r *startRamp) step(now time.Time, wanted, serving, owned func(string) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.queue) == 0 && len(r.released) == 0 {
		switch {
		case r.members == nil:
		case r.idleSince.IsZero():
			r.idleSince = now
		case now.Sub(r.idleSince) >= rampGrace:
			r.members, r.idleSince = nil, time.Time{}
		}
		return
	}
	for name, since := range r.released {
		age := now.Sub(since)
		switch {
		case !wanted(name), serving(name), !owned(name) && age >= rampNotOwned:
			delete(r.released, name)
		case age >= rampStuck:
			loglevel.Warnf("[AGENT:RAMP] scope %s is not serving %s after its start; going on with the next ones", name, age.Round(time.Second))
			delete(r.released, name)
		}
	}
	r.queue = slices.DeleteFunc(r.queue, func(name string) bool { return !wanted(name) })
	if len(r.queue) == 0 && len(r.released) == 0 {
		r.idleSince = now // the grace runs from here
		return
	}
	n := min(r.size()-len(r.released), len(r.queue))
	if n <= 0 {
		return
	}
	if r.released == nil {
		r.released = map[string]time.Time{}
	}
	for _, name := range r.queue[:n] {
		r.released[name] = now
	}
	r.queue = r.queue[n:]
	if len(r.queue) == 0 {
		loglevel.Infof("[AGENT:RAMP] the last batch is starting")
	}
}

// newlyEnabled lists the scopes of next that were not to be served in old and are now.
func newlyEnabled(old, next map[string]config.ScopeConfig) []string {
	var names []string
	for name, sc := range next {
		if before, existed := old[name]; !sc.DNSMasqDisabled && (!existed || before.DNSMasqDisabled) {
			names = append(names, name)
		}
	}
	return names
}

// SetScopeStartBatch sets how many scopes start together after a change that enables many; 0 is the default.
func (a *Agent) SetScopeStartBatch(n int) { a.ramp.setBatch(n) }

// StartQueued reports whether the scope is waiting for its start batch.
func (a *Agent) StartQueued(scope string) bool { return a.ramp.waits(scope) }

// StartExpected reports whether the scope belongs to a batched start that is still running.
func (a *Agent) StartExpected(name string) bool { return a.ramp.expected(name) }

// StartQueueLen is the number of scopes still waiting.
func (a *Agent) StartQueueLen() int { return a.ramp.queued() }
