// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"fmt"
	"slices"
	"time"
)

// dualAddressAfter is how long both cores must have held the address: a handover overlaps for a moment.
const dualAddressAfter = 20 * time.Second

// dualAddress reports a scope whose address this core holds (VRRP master) although it does not serve it and a peer,
// still reachable, does. The two cannot hear each other's VRRP on that network: a filter, port isolation or a split
// network.
func (a *Agent) dualAddress(scope, vrrpState string, now time.Time) (PlaneHealth, bool) {
	other := ""
	if vrrpState == "MASTER" && a.observer != nil {
		for _, p := range a.observer.Snapshot() {
			if p.Reachable && p.Identity != nil && slices.Contains(p.Identity.Serving, scope) {
				other = p.Identity.Role
				break
			}
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if other == "" || a.serving[scope] {
		delete(a.dualSince, scope)
		return PlaneHealth{}, false
	}
	since, ok := a.dualSince[scope]
	if !ok {
		if a.dualSince == nil {
			a.dualSince = map[string]time.Time{}
		}
		a.dualSince[scope], since = now, now
	}
	if now.Sub(since) < dualAddressAfter {
		return PlaneHealth{}, false
	}
	return PlaneHealth{Scope: scope, What: "vip_held_twice", Detail: fmt.Sprintf(
		"this core and %s both hold the address: the VRRP heartbeat does not pass between them on this network", other)}, true
}
