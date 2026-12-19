// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestJobViewAndHeldWarnings(t *testing.T) {
	warnings := []string{"NO TOKEN: scope a", "DUAL-ACTIVE: scope a", "UNSERVED: scope b"}
	j := &jobState{}
	now := time.Now()
	if got := j.holdWarnings(now, warnings); !slices.Equal(got, warnings) {
		t.Fatalf("idle: %v", got)
	}

	end := j.begin("applying", 3)
	if got := j.holdWarnings(now, warnings); !slices.Equal(got, warnings[1:2]) {
		t.Fatalf("busy: %v", got)
	}
	v := j.view(now)
	if !v.Busy || len(v.Held) != 2 {
		t.Fatalf("view: %+v", v)
	}
	if got := j.holdWarnings(now.Add(jobUnservedMax+time.Second), warnings); !slices.Equal(got, warnings[1:]) {
		t.Fatalf("unserved must show after its limit: %v", got)
	}
	end("")
	after := now.Add(jobUnservedMax + time.Second + jobSettle + time.Second)
	if got := j.holdWarnings(after, warnings); !slices.Equal(got, warnings) {
		t.Fatalf("after the settle time: %v", got)
	}
}

func TestJobViewApply(t *testing.T) {
	now := time.Now()
	p := &coreProgress{}
	p.Apply.Start, p.Apply.Serving, p.Apply.Since = 4, 1, now.UnixMilli()
	q := &coreProgress{}
	q.Apply.Start, q.Apply.Serving, q.Apply.Since = 4, 2, now.UnixMilli()
	j := &jobState{names: []string{"core-1", "core-2"}, cores: map[string]*coreProgress{"core-1": p, "core-2": q}}
	if v := j.view(now); !v.Busy || v.Done != 3 || v.Total != 4 || v.Label != "Applying 3/4" {
		t.Fatalf("running: %+v", v)
	}
	q.Apply.Serving = 3
	if v := j.view(now); v.Busy || v.Done != 4 {
		t.Fatalf("finished: %+v", v)
	}
}

func TestPendingPreview(t *testing.T) {
	d := pendingPageData{ScopeDiffs: []scopeDiffEntry{{Kind: "added"}, {Kind: "changed", ScopeDisabled: true}}}
	got := d.Preview()
	for _, want := range []string{"1 scope(s) added", "1 scope(s) changed", "1 of them disabled"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q misses %q", got, want)
		}
	}
}
