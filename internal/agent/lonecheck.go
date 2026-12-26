// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/helper"
	"dnshived/internal/loglevel"
)

// A core that lost its peers cannot tell a dead peer from a cut link by the management network. Before it serves a
// scope alone, and while it does, it asks on the scope's own network whether another cluster server still answers.
const (
	loneCheckEvery = 3 * time.Second
	// loneCheckFresh bounds how old "nothing heard" may be when a scope is opened: the gradual opening of many scopes
	// outlasts an older answer, and another core may have started serving meanwhile.
	loneCheckFresh  = 7 * time.Second
	loneWantedFor   = 30 * time.Second
	loneCheckRounds = 4
	// loneSilence is how long nothing may have been heard before serving again. It grows with the role, so that
	// cores which all yielded to each other come back one after the other instead of together.
	loneSilence = 10 * time.Second
	// loneTurn is how long a core waits after becoming alone before it takes its own networks back: a majority needs
	// a few seconds longer to take them over than the lone core needs to decide, and is heard by then.
	loneTurn = 10 * time.Second
)

type loneCheck struct {
	mu      sync.Mutex
	running bool
	wanted  map[string]time.Time
	checked map[string]time.Time
	heard   map[string]time.Time
	since   time.Time                                    // when this core began asking as a lone one; zero while it has peers
	ask     func([]helper.InterfaceItem) ([]bool, error) // tests only; nil asks the helper
}

func (a *Agent) roleIndex() int {
	return max(slices.Index([]string{config.RoleCore1, config.RoleCore2, config.RoleCore3}, a.role), 0)
}

func (a *Agent) silenceNeeded() time.Duration { return loneSilence * time.Duration(1+a.roleIndex()) }

// notLone ends a lone episode and remembers that this core serves scope while it still has peers.
func (a *Agent) notLone(scope string, now time.Time) {
	a.mu.Lock()
	serving := a.relayAuthorized[scope]
	a.mu.Unlock()

	a.lone.mu.Lock()
	a.lone.since = time.Time{}
	a.lone.mu.Unlock()
	if serving {
		a.keepScope(scope)
	}
}

// otherServerRefusal reports why scope must not be served alone, "" if it may. A scope this core already serves
// keeps being served until something is heard; one it does not serve waits for the first answer.
func (a *Agent) otherServerRefusal(scope string, now time.Time) string {
	if a.helperClient == nil && a.lone.ask == nil {
		return ""
	}
	a.mu.Lock()
	serving := a.relayAuthorized[scope]
	a.mu.Unlock()

	l := &a.lone
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.wanted == nil {
		l.wanted, l.checked, l.heard = map[string]time.Time{}, map[string]time.Time{}, map[string]time.Time{}
	}
	l.wanted[scope] = now
	if l.since.IsZero() {
		l.since = now
	}
	if !l.running {
		l.running = true
		go a.loneCheckLoop()
	}
	if at, ok := l.heard[scope]; ok && now.Sub(at) < a.silenceNeeded() {
		return "another cluster server still answers DHCP on this scope's network"
	}
	if at, ok := l.checked[scope]; !serving && (!ok || now.Sub(at) >= loneCheckFresh) {
		return "not yet asked whether another cluster server answers on this scope's network"
	}
	if !serving && now.Sub(l.since) < loneTurn {
		return "waiting for its turn: another core may be taking this scope over"
	}
	return ""
}

// loneCheckLoop asks until no scope has wanted an answer for loneWantedFor.
func (a *Agent) loneCheckLoop() {
	tick := time.NewTicker(loneCheckEvery)
	defer tick.Stop()
	for {
		names := a.loneWanted(time.Now())
		if len(names) == 0 {
			return
		}
		a.loneRound(names)
		<-tick.C
	}
}

// loneWanted lists the scopes to ask about; with none it marks the loop as stopped.
func (a *Agent) loneWanted(now time.Time) []string {
	l := &a.lone
	l.mu.Lock()
	defer l.mu.Unlock()
	var names []string
	for scope, at := range l.wanted {
		if now.Sub(at) >= loneWantedFor {
			delete(l.wanted, scope)
			continue
		}
		names = append(names, scope)
	}
	slices.Sort(names)
	l.running = len(names) > 0
	return names
}

func (a *Agent) loneRound(names []string) {
	items := make([]helper.InterfaceItem, 0, len(names))
	for _, name := range names {
		if sc, ok := a.scopeConfig(name); ok {
			items = append(items, helper.InterfaceItem{Scope: name, Parent: a.localParent(sc.Parent), VLANID: sc.VLANID, VIP: sc.VIP})
		}
	}
	ask := a.lone.ask
	if ask == nil {
		sum := sha256.Sum256([]byte("dnshived-lone-check:" + a.nodeID))
		mac := fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", sum[0], sum[1], sum[2], sum[3], sum[4])
		ask = func(items []helper.InterfaceItem) ([]bool, error) { return a.helperClient.DHCPHeard(mac, items) }
	}
	runConcurrent(slices.Collect(slices.Chunk(items, helper.MaxBatchItems)), loneCheckRounds, func(batch []helper.InterfaceItem) {
		heard, err := ask(batch)
		// A check that cannot run must not stop a core that is the last one left: it counts as nothing heard.
		if errors.Is(err, helper.ErrUnsupported) {
			loglevel.WarnOnChange("lone-check", "unsupported", "[AGENT:LONE_CHECK] the running helper is older and cannot ask the networks; restart dnshived-helper")
		} else if err != nil {
			loglevel.WarnOnChange("lone-check", "failed", "[AGENT:LONE_CHECK] asking the networks failed: %v", err)
		}
		now := time.Now()
		var news, others []string
		a.mu.Lock()
		serving := maps.Clone(a.relayAuthorized)
		a.mu.Unlock()
		a.lone.mu.Lock()
		for i, it := range batch {
			a.lone.checked[it.Scope] = now
			if i < len(heard) && heard[i] {
				if at, ok := a.lone.heard[it.Scope]; !ok || now.Sub(at) >= a.silenceNeeded() {
					news = append(news, it.Scope)
				}
				a.lone.heard[it.Scope] = now
				if !serving[it.Scope] {
					others = append(others, it.Scope)
				}
			}
		}
		a.lone.mu.Unlock()
		// Another server has it now: if that one goes too, it is not this core's to take.
		for _, scope := range others {
			a.forgetScope(scope)
		}
		for _, scope := range news {
			loglevel.Warnf("[AGENT:LONE_CHECK] scope %s: another cluster server answers DHCP here although no peer can be reached — this core does not serve it", scope)
		}
	})
}

// withheldScopes lists the scopes whose address this core must not even claim: it cannot reach a majority, does not
// serve them, and another server answers on their network. A core that hears no heartbeat there would take the
// address whatever its priority, so the scope gets no heartbeat instance at all until the other server falls silent.
func (a *Agent) withheldScopes(scopes map[string]config.ScopeConfig, now time.Time) map[string]bool {
	out := map[string]bool{}
	if a.observer != nil && !a.observer.Quorum().HasQuorum && (a.helperClient != nil || a.lone.ask != nil) {
		a.mu.Lock()
		idle := make([]string, 0, len(scopes))
		for scope := range scopes {
			if !a.serving[scope] {
				idle = append(idle, scope)
			}
		}
		a.mu.Unlock()
		l := &a.lone
		l.mu.Lock()
		if l.wanted == nil {
			l.wanted, l.checked, l.heard = map[string]time.Time{}, map[string]time.Time{}, map[string]time.Time{}
		}
		for _, scope := range idle {
			l.wanted[scope] = now
			if at, ok := l.heard[scope]; ok && now.Sub(at) < a.silenceNeeded() {
				out[scope] = true
			}
		}
		if len(idle) > 0 && !l.running {
			l.running = true
			go a.loneCheckLoop()
		}
		l.mu.Unlock()
	}
	a.mu.Lock()
	changed := len(out) != len(a.vipWithheld)
	a.vipWithheld = out
	a.mu.Unlock()
	if changed {
		loglevel.Warnf("[AGENT:VRRP_WITHHELD] %d scope address(es) left to another server that answers on their network", len(out))
	}
	return out
}

func (a *Agent) addressWithheld(scope string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.vipWithheld[scope]
}

func (a *Agent) anyAddressWithheld() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.vipWithheld) > 0
}
