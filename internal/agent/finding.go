// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"maps"
	"slices"
)

// SetFinding adds a health finding the agent cannot see itself to every health check under key; nil removes it.
func (a *Agent) SetFinding(key string, f *PlaneHealth) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if f == nil {
		delete(a.external, key)
		return
	}
	if a.external == nil {
		a.external = map[string]PlaneHealth{}
	}
	a.external[key] = *f
}

func (a *Agent) externalFindings() []PlaneHealth {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []PlaneHealth
	for _, key := range slices.Sorted(maps.Keys(a.external)) {
		out = append(out, a.external[key])
	}
	return out
}
