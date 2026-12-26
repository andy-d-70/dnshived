// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"sync"
	"testing"
)

// A refused scope must give up the address: at equal priority the higher address wins, serving or not.
func TestYieldAddress(t *testing.T) {
	decisions := []gateDecision{{scope: "refused", priority: vrrpPriorityServing}, {scope: "opened", priority: vrrpPriorityServing}}
	var refused sync.Map
	refused.Store("refused", true)
	yieldAddress(decisions, &refused)
	if decisions[0].priority != vrrpPriorityPenalized || decisions[1].priority != vrrpPriorityServing {
		t.Fatalf("priorities = %d, %d", decisions[0].priority, decisions[1].priority)
	}
}
