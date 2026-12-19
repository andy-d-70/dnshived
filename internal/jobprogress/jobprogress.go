// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package jobprogress keeps the steps of the staging or commit a core is working on, for the web interface to show.
package jobprogress

import (
	"fmt"
	"sync"
	"time"
)

const maxSteps = 200

// Step is one line of what happened.
type Step struct {
	TimeMs int64  `json:"t"`
	Text   string `json:"text"`
	Bad    bool   `json:"bad,omitempty"`
}

// Report is the state of the running or last job.
type Report struct {
	Busy    bool   `json:"busy"`
	Kind    string `json:"kind,omitempty"`
	StartMs int64  `json:"start,omitempty"`
	Steps   []Step `json:"steps,omitempty"`
}

// Tracker collects the steps of one core. The zero value is ready to use.
type Tracker struct {
	mu      sync.Mutex
	running int
	report  Report
}

// Default is the tracker of this process.
var Default Tracker

// Begin starts a job and returns the function that ends it. A job begun while another runs joins it.
func (t *Tracker) Begin(kind string) (end func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.running == 0 {
		t.report = Report{Kind: kind, StartMs: time.Now().UnixMilli()}
	}
	t.running++
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.running--
		})
	}
}

// Stepf adds a line to the running job; outside a job it is dropped.
func (t *Tracker) Stepf(bad bool, format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.running == 0 || len(t.report.Steps) >= maxSteps {
		return
	}
	t.report.Steps = append(t.report.Steps, Step{TimeMs: time.Now().UnixMilli(), Text: fmt.Sprintf(format, args...), Bad: bad})
}

// Snapshot returns a copy of the running or last job.
func (t *Tracker) Snapshot() Report {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.report
	r.Busy = t.running > 0
	r.Steps = append([]Step(nil), t.report.Steps...)
	return r
}
