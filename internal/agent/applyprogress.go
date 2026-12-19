// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"sync"
	"time"

	"dnshived/internal/config"
)

// applyWatchFor is how long a change of the scope set is followed.
const applyWatchFor = 10 * time.Minute

// ApplyState counts, for the scopes the latest changes switched on or off, what this core does about them.
type ApplyState struct {
	Start    int   `json:"start"`    // scopes to be served by some core
	Serving  int   `json:"serving"`  // of those, served by this core
	Stop     int   `json:"stop"`     // scopes to be served by none
	Stopping int   `json:"stopping"` // of those, still served by this core
	SinceMs  int64 `json:"since,omitempty"`
}

type applyWatch struct {
	mu    sync.Mutex
	since time.Time
	want  map[string]bool // scope -> to be served
}

func (w *applyWatch) note(old, next map[string]config.ScopeConfig, now time.Time) {
	changed := map[string]bool{}
	for name, sc := range next {
		was, existed := old[name]
		if on := !sc.DNSMasqDisabled; on != (existed && !was.DNSMasqDisabled) {
			changed[name] = on
		}
	}
	for name, sc := range old {
		if _, kept := next[name]; !kept && !sc.DNSMasqDisabled {
			changed[name] = false
		}
	}
	if len(changed) == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.want, w.since = changed, now
}

func (w *applyWatch) state(serving map[string]bool, now time.Time) ApplyState {
	w.mu.Lock()
	defer w.mu.Unlock()
	var s ApplyState
	if w.want == nil || now.Sub(w.since) > applyWatchFor {
		return s
	}
	s.SinceMs = w.since.UnixMilli()
	for name, on := range w.want {
		switch {
		case on:
			s.Start++
			if serving[name] {
				s.Serving++
			}
		default:
			s.Stop++
			if serving[name] {
				s.Stopping++
			}
		}
	}
	return s
}

// ApplyProgress reports how far this core is with the latest changes of the scope set.
func (a *Agent) ApplyProgress() ApplyState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.applyWatch.state(a.serving, time.Now())
}
