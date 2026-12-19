// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package jobprogress

import "testing"

func TestTracker(t *testing.T) {
	var tr Tracker
	tr.Stepf(false, "outside a job")
	end := tr.Begin("staging")
	inner := tr.Begin("applying")
	tr.Stepf(false, "received %d changes", 3)
	inner()
	inner()
	r := tr.Snapshot()
	if !r.Busy || r.Kind != "staging" || len(r.Steps) != 1 || r.Steps[0].Text != "received 3 changes" {
		t.Fatalf("running job: %+v", r)
	}
	end()
	if tr.Snapshot().Busy {
		t.Fatal("still busy after the end")
	}
	end = tr.Begin("applying")
	defer end()
	for range maxSteps + 5 {
		tr.Stepf(false, "x")
	}
	if n := len(tr.Snapshot().Steps); n != maxSteps {
		t.Fatalf("steps: %d", n)
	}
}
