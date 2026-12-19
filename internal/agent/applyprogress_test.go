// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"
	"time"

	"dnshived/internal/config"
)

func TestApplyWatch(t *testing.T) {
	off := config.ScopeConfig{DNSMasqDisabled: true}
	on := config.ScopeConfig{}
	var w applyWatch
	now := time.Now()
	w.note(map[string]config.ScopeConfig{"a": off, "b": on, "c": on, "d": on},
		map[string]config.ScopeConfig{"a": on, "b": off, "d": on, "e": off}, now)
	got := w.state(map[string]bool{"a": true, "c": true, "d": true}, now)
	got.SinceMs = 0
	if want := (ApplyState{Start: 1, Serving: 1, Stop: 2, Stopping: 1}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if got := w.state(nil, now.Add(applyWatchFor+time.Second)); got != (ApplyState{}) {
		t.Fatalf("old change still reported: %+v", got)
	}
}
