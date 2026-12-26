// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package desired

import (
	"dnshived/internal/loglevel"
	"slices"
	"sync"
	"time"

	"dnshived/internal/fsm"
)

// Engine holds the current desired-state map and advances generation only
// while the node is STABLE.
// approvalWindow is how long a rebalance approval moves ownership. Whether it applies depends on what each core has
// itself seen of the preferred one, so an approval that never lapsed could keep the cores' maps apart for good.
const approvalWindow = 5 * time.Minute

type approvalSighting struct {
	approvedAt time.Time
	first      time.Time
}

type Engine struct {
	approvals  map[string]approvalSighting
	mu         sync.RWMutex
	scopes     []ScopeDefinition
	current    Map
	lastChange int64

	// Worker stability tracking — a worker becomes "stable" after being
	// continuously alive for rebalanceDelay.
	core1AliveAt   time.Time // when core-1 was first seen continuously alive
	core2AliveAt   time.Time
	core3AliveAt   time.Time
	wasCore1Alive  bool
	wasCore2Alive  bool
	wasCore3Alive  bool
	rebalanceDelay time.Duration

	// seeded is set once the engine took the cluster's assignment (Seed).
	seeded bool

	trunkDownSince   map[string]time.Time
	trunkGracePeriod time.Duration

	trunkGraceMin time.Duration
	trunkGraceMax time.Duration

	// ownerUnserved tracks, per scope, since when this engine's own last
	// owner has been seen not serving it; past unservedGrace that owner is
	// no longer kept, so every node falls back to the same deterministic
	// choice instead of each holding on to its own memory.
	ownerUnserved map[string]ownerUnservedState
	unservedGrace time.Duration
	// expectedUnserved: see SetExpectedUnserved.
	expectedUnserved func(scope string) bool

	// OnGenerationChange fires (async) when generation advances, so the
	// observer's announced generation can be updated.
	OnGenerationChange func(generation uint64)
}

type ownerUnservedState struct {
	owner string
	since time.Time
	// disputed: a peer's map at the same generation names another owner,
	// so the grace is skipped.
	disputed bool
}

// DefaultUnservedGrace is how long a remembered owner may be seen not
// serving its scope before the engine stops keeping it.
const DefaultUnservedGrace = 30 * time.Second

// New creates an engine starting at the given generation with an empty,
// non-authoritative map.
func New(initialGen uint64, scopes []ScopeDefinition, rebalanceDelay, trunkGracePeriod time.Duration) *Engine {
	if len(scopes) == 0 {
		scopes = DefaultScopes()
	}
	if rebalanceDelay == 0 {
		rebalanceDelay = 60 * time.Second
	}
	if trunkGracePeriod == 0 {
		trunkGracePeriod = 30 * time.Second
	}
	return &Engine{
		scopes: scopes,
		current: Map{
			Assignments:   nil,
			Authoritative: false,
			Generation:    initialGen,
		},
		lastChange:       time.Now().Unix(),
		rebalanceDelay:   rebalanceDelay,
		trunkDownSince:   make(map[string]time.Time),
		trunkGracePeriod: trunkGracePeriod,
		ownerUnserved:    make(map[string]ownerUnservedState),
		unservedGrace:    DefaultUnservedGrace,
	}
}

// DisputeUnservedOwners marks scopes a peer's map disagrees on: an owner
// this engine remembers but has already seen not serving is dropped on
// the next pass instead of after the grace. Owners seen serving are
// unaffected.
func (e *Engine) DisputeUnservedOwners(scopes []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range scopes {
		if st, ok := e.ownerUnserved[s]; ok {
			st.disputed = true
			e.ownerUnserved[s] = st
		}
	}
}

// SetExpectedUnserved names the scopes that are not served on purpose; their reassignment is not reported. f must
// not call back into the engine.
func (e *Engine) SetExpectedUnserved(f func(scope string) bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.expectedUnserved = f
}

func (e *Engine) SetUnservedGrace(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.unservedGrace = d
}

// Reconcile recomputes desired state from current FSM state and worker
// liveness.
func (e *Engine) Reconcile(state fsm.State, live WorkerLiveness, genFloor uint64) Map {
	now := time.Now()

	// Held for the ENTIRE pass, including Compute() — not released and
	// reacquired around it.
	e.mu.Lock()
	defer e.mu.Unlock()

	if live.Core1Alive && !e.wasCore1Alive {
		e.core1AliveAt = now // just came alive
	}
	if !live.Core1Alive {
		e.core1AliveAt = time.Time{} // reset
	}
	e.wasCore1Alive = live.Core1Alive

	if live.Core2Alive && !e.wasCore2Alive {
		e.core2AliveAt = now
	}
	if !live.Core2Alive {
		e.core2AliveAt = time.Time{}
	}
	e.wasCore2Alive = live.Core2Alive

	if live.Core3Alive && !e.wasCore3Alive {
		e.core3AliveAt = now
	}
	if !live.Core3Alive {
		e.core3AliveAt = time.Time{}
	}
	e.wasCore3Alive = live.Core3Alive

	// A core role is stable if it has been continuously alive for rebalanceDelay.
	live.Core1Stable = live.Core1Alive &&
		!e.core1AliveAt.IsZero() &&
		now.Sub(e.core1AliveAt) >= e.rebalanceDelay
	live.Core2Stable = live.Core2Alive &&
		!e.core2AliveAt.IsZero() &&
		now.Sub(e.core2AliveAt) >= e.rebalanceDelay
	live.Core3Stable = live.Core3Alive &&
		!e.core3AliveAt.IsZero() &&
		now.Sub(e.core3AliveAt) >= e.rebalanceDelay

	live.Core1AliveSince = e.core1AliveAt
	live.Core2AliveSince = e.core2AliveAt
	live.Core3AliveSince = e.core3AliveAt

	if live.TrunkHealth != nil {
		debounced := make(map[string]map[string]bool, len(live.TrunkHealth))
		for role, byParent := range live.TrunkHealth {
			out := make(map[string]bool, len(byParent))
			for parent, healthy := range byParent {
				key := role + "|" + parent
				if healthy {
					delete(e.trunkDownSince, key)
					out[parent] = true
					continue
				}
				since, seen := e.trunkDownSince[key]
				if !seen {
					since = now
					e.trunkDownSince[key] = now
				}
				out[parent] = now.Sub(since) < e.graceFor(role, parent, live.TrunkScore)
			}
			debounced[role] = out
		}
		live.TrunkHealth = debounced
	}

	// Current owner per scope: what is observably serving, else this
	// engine's own last answer.
	currentServing := make(CurrentServing)
	kept := make(map[string]bool, len(e.current.Assignments))
	disabled := make(map[string]bool)
	for _, s := range e.scopes {
		if s.Disabled {
			disabled[s.Name] = true
		}
	}
	for _, a := range e.current.Assignments {
		if a.Owner == "" {
			continue
		}
		kept[a.Scope] = true
		if live.Observed[a.Scope] == a.Owner {
			delete(e.ownerUnserved, a.Scope)
			currentServing[a.Scope] = a.Owner
			continue
		}
		st, tracked := e.ownerUnserved[a.Scope]
		if !tracked || st.owner != a.Owner {
			e.ownerUnserved[a.Scope] = ownerUnservedState{owner: a.Owner, since: now}
			currentServing[a.Scope] = a.Owner
			continue
		}
		if now.Sub(st.since) < e.unservedGrace && !st.disputed {
			currentServing[a.Scope] = a.Owner
			continue
		}
		if _, observedOther := live.Observed[a.Scope]; !observedOther && !disabled[a.Scope] && (e.expectedUnserved == nil || !e.expectedUnserved(a.Scope)) {
			why := ""
			if st.disputed && now.Sub(st.since) < e.unservedGrace {
				why = ", a peer's map at the same generation names another owner"
			}
			loglevel.Infof("[DESIRED:STICKY] scope %s: last owner %s seen not serving for %s%s — no longer kept, owner recomputed",
				a.Scope, a.Owner, now.Sub(st.since).Round(time.Second), why)
		}
		delete(e.ownerUnserved, a.Scope)
	}
	for scope := range e.ownerUnserved {
		if !kept[scope] {
			delete(e.ownerUnserved, scope)
		}
	}
	for scope, owner := range live.Observed {
		currentServing[scope] = owner
	}

	assignments := Compute(e.currentApprovals(now), live, currentServing)
	stable := state == fsm.StateStable

	if !stable {
		// Non-authoritative: expose the computed map, freeze generation.
		e.current.Assignments = assignments
		e.current.Authoritative = false
		return e.current
	}

	// STABLE: authoritative. First, fast-forward generation to the
	// quorum-grounded floor if we are behind it (rejoin case).
	floored := false
	if e.current.Generation < genFloor {
		e.current.Generation = genFloor
		floored = true
	}

	// Determine whether ownership actually changed vs. what we last held.
	ownershipChanged := !Equal(e.current.Assignments, assignments)
	firstAuthoritative := !e.current.Authoritative
	previous := e.current.Assignments
	e.current.Assignments = assignments
	e.current.Authoritative = true

	// Generation accounting — the three cases are mutually exclusive in
	// effect:
	moved := false
	switch {
	case floored:
		// Landed exactly at the floor. No extra bump.
		moved = true
	case ownershipChanged || firstAuthoritative:
		e.current.Generation++
		moved = true
	}

	if ownershipChanged || firstAuthoritative {
		logOwnerChanges(previous, assignments, firstAuthoritative, e.current.Generation)
	}

	if moved {
		e.lastChange = time.Now().Unix()
		if e.OnGenerationChange != nil {
			gen := e.current.Generation
			cb := e.OnGenerationChange
			go cb(gen)
		}
	}

	return e.current
}

// currentApprovals returns the scopes with lapsed rebalance approvals removed. The window starts when this engine
// first sees an approval, so it does not depend on the cores' clocks agreeing. The caller holds mu.
func (e *Engine) currentApprovals(now time.Time) []ScopeDefinition {
	out := slices.Clone(e.scopes)
	for i := range out {
		at := out[i].RebalanceApprovedAt
		if at.IsZero() {
			continue
		}
		seen, ok := e.approvals[out[i].Name]
		if !ok || !seen.approvedAt.Equal(at) {
			if e.approvals == nil {
				e.approvals = make(map[string]approvalSighting)
			}
			seen = approvalSighting{approvedAt: at, first: now}
			e.approvals[out[i].Name] = seen
		}
		if now.Sub(seen.first) >= approvalWindow {
			out[i].RebalanceApprovedAt = time.Time{}
		}
	}
	return out
}

// Seed gives an engine that has never been authoritative the cluster's current owners, so a restarted core keeps
// the scopes it served (stickiness within the unserved grace) instead of computing a map from nothing that hands
// them to their preferred cores. It acts once and never after the engine was authoritative.
func (e *Engine) Seed(owners map[string]string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.seeded || e.current.Authoritative || len(owners) == 0 {
		return false
	}
	e.seeded = true
	known := make(map[string]string, len(e.current.Assignments))
	for _, a := range e.current.Assignments {
		known[a.Scope] = a.Owner
	}
	out := make([]Assignment, 0, len(e.scopes))
	for _, sd := range e.scopes {
		owner := owners[sd.Name]
		if !slices.Contains(coreRoleOrder, owner) {
			owner = known[sd.Name]
		}
		out = append(out, Assignment{Scope: sd.Name, Owner: owner})
	}
	e.current.Assignments = out
	return true
}

// Snapshot returns a copy of the current desired-state map.
func (e *Engine) Snapshot() Map {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.current
	if e.current.Assignments != nil {
		cp.Assignments = make([]Assignment, len(e.current.Assignments))
		copy(cp.Assignments, e.current.Assignments)
	}
	return cp
}

// SetScopes replaces the engine's own scope→preferred-worker definitions
// used by the next Reconcile's Compute() call.
func (e *Engine) SetScopes(scopes []ScopeDefinition) {
	if len(scopes) == 0 {
		scopes = DefaultScopes()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.scopes = scopes
}

// SetTrunkGraceRange enables the continuous, score-based grace period.
func (e *Engine) SetTrunkGraceRange(min, max time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.trunkGraceMin = min
	e.trunkGraceMax = max
}

// graceFor returns the grace period to use for one (role, parent)
// trunk-down debounce this tick.
func (e *Engine) graceFor(role, parent string, scores map[string]map[string]int) time.Duration {
	if e.trunkGraceMin == 0 && e.trunkGraceMax == 0 {
		return e.trunkGracePeriod
	}
	byParent, ok := scores[role]
	if !ok {
		return e.trunkGracePeriod
	}
	score, ok := byParent[parent]
	if !ok {
		return e.trunkGracePeriod
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	span := e.trunkGraceMax - e.trunkGraceMin
	return e.trunkGraceMin + time.Duration(float64(span)*float64(score)/100)
}

// Generation returns the current generation.
func (e *Engine) Generation() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.current.Generation
}

// OwnedScopes returns the scopes owned by the given role under the CURRENT
// map, but ONLY if the map is authoritative.
func (e *Engine) OwnedScopes(role string) (scopes []string, generation uint64) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.current.Authoritative {
		return nil, e.current.Generation
	}
	for _, a := range e.current.Assignments {
		if a.Owner == role {
			scopes = append(scopes, a.Scope)
		}
	}
	return scopes, e.current.Generation
}

func ownerLabel(owner string) string {
	if owner == OwnerNone {
		return "none"
	}
	return owner
}

func logOwnerChanges(previous, current []Assignment, first bool, generation uint64) {
	before := make(map[string]string, len(previous))
	for _, a := range previous {
		before[a.Scope] = a.Owner
	}
	for _, a := range current {
		old, had := before[a.Scope]
		if !first && had && old == a.Owner {
			continue
		}
		if first {
			old = OwnerNone
		}
		loglevel.Infof("[DESIRED:OWNER] scope %s: %s -> %s (generation %d)", a.Scope, ownerLabel(old), ownerLabel(a.Owner), generation)
	}
}
