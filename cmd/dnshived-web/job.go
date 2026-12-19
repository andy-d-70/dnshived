// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	jobFetchEvery  = 700 * time.Millisecond
	jobIdleEvery   = 5 * time.Second
	jobGiveUp      = 5 * time.Minute  // an apply that has not finished by then is unconfirmed
	jobSettle      = 30 * time.Second // warnings stay held this long after the work ends
	jobHoldAtMost  = 10 * time.Minute
	jobUnservedMax = 30 * time.Second
	jobShowResult  = time.Minute
)

var jobClient = &http.Client{Timeout: 2 * time.Second, Transport: clusterTransport}

type jobLine struct {
	T    int64  `json:"t"`
	Who  string `json:"who"`
	Text string `json:"text"`
	Bad  bool   `json:"bad,omitempty"`
}

type coreProgress struct {
	Busy  bool   `json:"busy"`
	Kind  string `json:"kind"`
	Start int64  `json:"start"`
	Steps []struct {
		T    int64  `json:"t"`
		Text string `json:"text"`
		Bad  bool   `json:"bad"`
	} `json:"steps"`
	Apply struct {
		Start    int   `json:"start"`
		Serving  int   `json:"serving"`
		Stop     int   `json:"stop"`
		Stopping int   `json:"stopping"`
		Since    int64 `json:"since"`
	} `json:"apply"`
	err error
}

type jobCore struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

type jobView struct {
	Active bool      `json:"active"`
	Busy   bool      `json:"busy"`
	Bad    bool      `json:"bad"`
	Title  string    `json:"title,omitempty"`
	Label  string    `json:"label,omitempty"`
	Status string    `json:"status,omitempty"`
	Done   int       `json:"done"`
	Total  int       `json:"total"`
	Cores  []jobCore `json:"cores,omitempty"`
	Lines  []jobLine `json:"lines,omitempty"`
	Held   []string  `json:"held,omitempty"`
}

// jobState follows the staging or commit under way, whether this web instance or another one started it.
type jobState struct {
	mu       sync.Mutex
	kind     string
	start    time.Time
	sending  int
	problem  string
	lines    []jobLine
	answered map[string]bool
	cores    map[string]*coreProgress
	names    []string
	fetched  time.Time
	fetching bool

	busySince, lastBusy time.Time
	held                []string
	unservedAt          map[string]time.Time
}

var webJobs = &jobState{}

// begin records a request this instance sends to the cores; end takes what went wrong, or "".
func (j *jobState) begin(kind string, cores int) (end func(problem string)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	if j.sending == 0 {
		j.kind, j.start, j.problem = kind, now, ""
		j.lines, j.answered = nil, map[string]bool{}
	}
	j.sending++
	j.lines = append(j.lines, jobLine{T: now.UnixMilli(), Who: "web", Text: fmt.Sprintf("sending to %d core(s)", cores)})
	var once sync.Once
	return func(problem string) {
		once.Do(func() {
			j.mu.Lock()
			defer j.mu.Unlock()
			j.sending--
			if problem != "" {
				j.problem = problem
				j.lines = append(j.lines, jobLine{T: time.Now().UnixMilli(), Who: "web", Text: problem, Bad: true})
			}
		})
	}
}

// answer records one core's reply to a request begun with begin.
func (j *jobState) answer(core string, took time.Duration, status int, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	line := jobLine{T: time.Now().UnixMilli(), Who: core, Text: fmt.Sprintf("answered after %s", took.Round(100*time.Millisecond))}
	switch {
	case err != nil:
		line.Text, line.Bad = "no answer: "+err.Error(), true
	case status != http.StatusOK:
		line.Text, line.Bad = fmt.Sprintf("refused with status %d after %s", status, took.Round(100*time.Millisecond)), true
	}
	if j.answered != nil {
		j.answered[core] = true
	}
	j.lines = append(j.lines, line)
}

func fetchCoreProgress(n NodeConfig) *coreProgress {
	p := &coreProgress{}
	req, err := http.NewRequest(http.MethodGet, n.baseURL()+"/api/v1/progress", nil)
	if err != nil {
		p.err = err
		return p
	}
	if n.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+n.AdminToken)
	}
	resp, err := jobClient.Do(req)
	if err != nil {
		p.err = err
		return p
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		p.err = fmt.Errorf("status %d", resp.StatusCode)
		return p
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(p); err != nil {
		p.err = err
	}
	return p
}

// observe asks every core for its progress, at most once per jobFetchEvery however many pages are open.
func (j *jobState) observe(nodes []NodeConfig) {
	j.mu.Lock()
	every := jobIdleEvery
	if j.sending > 0 || (!j.lastBusy.IsZero() && time.Since(j.lastBusy) < jobShowResult) {
		every = jobFetchEvery
	}
	if j.fetching || time.Since(j.fetched) < every {
		j.mu.Unlock()
		return
	}
	j.fetching = true
	j.mu.Unlock()

	got := make([]*coreProgress, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = fetchCoreProgress(n)
		}()
	}
	wg.Wait()

	j.mu.Lock()
	defer j.mu.Unlock()
	j.fetching, j.fetched = false, time.Now()
	j.cores, j.names = map[string]*coreProgress{}, nil
	for i, n := range nodes {
		j.cores[n.Name] = got[i]
		j.names = append(j.names, n.Name)
	}
}

// view is the job as the pages show it.
func (j *jobState) view(now time.Time) jobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := jobView{Held: slices.Clone(j.held)}
	coreBusy, start, stop, serving, stopping := false, 0, 0, 0, 0
	var since int64
	kind, started := j.kind, j.start
	for _, name := range j.names {
		p := j.cores[name]
		if p.err != nil {
			continue
		}
		if p.Busy {
			coreBusy = true
			if j.sending == 0 && time.UnixMilli(p.Start).After(started.Add(time.Minute)) {
				kind, started = p.Kind, time.UnixMilli(p.Start)
			}
		}
		start, stop = max(start, p.Apply.Start), max(stop, p.Apply.Stop)
		serving += p.Apply.Serving
		stopping += p.Apply.Stopping
		since = max(since, p.Apply.Since)
	}
	// Counts of an earlier change do not belong to this job.
	if !started.IsZero() && time.UnixMilli(since).Before(started.Add(-5*time.Second)) {
		start, stop, serving, stopping = 0, 0, 0, 0
	}
	v.Total = start + stop
	v.Done = min(serving, start) + stop - min(stopping, stop)
	applyOpen := v.Done < v.Total && now.Sub(time.UnixMilli(since)) < jobGiveUp
	if applyOpen && !coreBusy && j.sending == 0 {
		kind, started = "applying", time.UnixMilli(since)
	}
	v.Busy = j.sending > 0 || coreBusy || applyOpen
	if kind == "" && coreBusy {
		kind = "working"
	}
	v.Active = v.Busy || (!j.start.IsZero() && now.Sub(j.lastBusy) < jobShowResult)
	if v.Busy {
		if j.busySince.IsZero() || now.Sub(j.lastBusy) > jobSettle {
			j.busySince = now
		}
		j.lastBusy = now
	}
	if !v.Active {
		return v
	}

	v.Lines = slices.Clone(j.lines)
	for _, name := range j.names {
		p := j.cores[name]
		c := jobCore{Name: name, State: "idle"}
		switch {
		case p.err != nil:
			c.State = "does not report"
		case p.Busy:
			c.State = "working"
		case p.Apply.Start+p.Apply.Stop > 0 && kind == "applying":
			c.State = fmt.Sprintf("serves %d", p.Apply.Serving)
		case j.answered[name]:
			c.State = "answered"
		}
		v.Cores = append(v.Cores, c)
		if p.err == nil && !started.IsZero() && time.UnixMilli(p.Start).After(started.Add(-5*time.Second)) {
			for _, s := range p.Steps {
				v.Lines = append(v.Lines, jobLine{T: s.T, Who: name, Text: s.Text, Bad: s.Bad})
			}
		}
	}
	slices.SortStableFunc(v.Lines, func(a, b jobLine) int { return int(a.T - b.T) })

	verb, past := "Staging changes", "Staged"
	if kind == "applying" {
		verb, past = "Applying changes", "Applied"
	}
	v.Title, v.Label = verb, strings.Fields(verb)[0]+"…"
	secs := int(now.Sub(started).Seconds())
	switch {
	case v.Busy && kind == "applying" && v.Total > 0:
		v.Label = fmt.Sprintf("Applying %d/%d", v.Done, v.Total)
		v.Status = fmt.Sprintf("Working … %d of %d scope changes done, %d s", v.Done, v.Total, secs)
	case v.Busy:
		if n := len(j.answered); j.sending > 0 {
			v.Label = fmt.Sprintf("%s %d/%d", strings.Fields(verb)[0], n, len(j.names))
		}
		v.Status = fmt.Sprintf("Working … %d s", secs)
	case j.problem != "":
		v.Bad, v.Title, v.Label, v.Status = true, verb+": failed", "Failed", j.problem
	case v.Done < v.Total:
		v.Bad, v.Title, v.Label = true, verb+": unconfirmed", "Unconfirmed"
		v.Status = fmt.Sprintf("Unconfirmed: %d of %d scope changes are not confirmed.", v.Total-v.Done, v.Total)
	default:
		v.Title, v.Label, v.Status = past, "", "Done."
	}
	return v
}

// holdWarnings keeps back the warnings that work under way causes by itself, until it has ended and settled. What it
// keeps back is listed, and logged when held and when released.
func (j *jobState) holdWarnings(now time.Time, warnings []string) []string {
	v := j.view(now)
	j.mu.Lock()
	defer j.mu.Unlock()
	holding := !j.busySince.IsZero() && (v.Busy || now.Sub(j.lastBusy) < jobSettle) && now.Sub(j.busySince) < jobHoldAtMost
	if j.unservedAt == nil {
		j.unservedAt = map[string]time.Time{}
	}
	var shown, held []string
	unserved := map[string]time.Time{}
	for _, w := range warnings {
		hold := holding && (strings.HasPrefix(w, "NO TOKEN:") || strings.HasPrefix(w, "TOKEN MISMATCH:"))
		if strings.HasPrefix(w, "UNSERVED:") {
			first, seen := j.unservedAt[w]
			if !seen {
				first = now
			}
			unserved[w] = first
			hold = holding && now.Sub(first) < jobUnservedMax
		}
		if hold {
			held = append(held, w)
		} else {
			shown = append(shown, w)
		}
	}
	for _, w := range held {
		if !slices.Contains(j.held, w) {
			log.Printf("[JOB:HELD] %s", w)
		}
	}
	for _, w := range j.held {
		switch {
		case slices.Contains(held, w):
		case slices.Contains(shown, w):
			log.Printf("[JOB:RAISED] still true: %s", w)
		default:
			log.Printf("[JOB:CLEARED] %s", w)
		}
	}
	j.held, j.unservedAt = held, unserved
	return shown
}

// handleJob (GET /api/job) is what the popup shows.
func handleJob(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		webJobs.observe(nodesIncludingSelf(ref.Load()))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(webJobs.view(time.Now()))
	}
}
