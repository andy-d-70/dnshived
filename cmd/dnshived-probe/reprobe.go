// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"log"
	"sync"
	"time"

	"dnshived/internal/config"
)

const (
	// reprobeWorkers bounds how many changed scopes are checked at once.
	reprobeWorkers = 16
	// reprobeViewAge is how long one fetch of the cluster's view serves the checks.
	reprobeViewAge = 2 * time.Second
)

// clusterView is what a scope check needs to know of the cluster.
type clusterView struct {
	byNodeID      map[string]probeConfigResponse
	defaultChecks []config.DNSCheck
	tokens        map[string]tokenInfo
}

// reprobeQueue checks changed scopes right away: a few at a time, each scope once, all from a shared view. A change
// to hundreds of scopes would otherwise ask every core for everything hundreds of times at once.
type reprobeQueue struct {
	workers int
	maxAge  time.Duration
	fetch   func() (clusterView, error)
	probe   func(clusterView, string)

	mu      sync.Mutex
	waiting []string
	queued  map[string]bool
	running int
	changes uint64 // a view fetched before the latest change may not show it

	viewMu      sync.Mutex
	view        clusterView
	viewErr     error
	viewAt      time.Time
	viewChanges uint64
}

func newReprobeQueue(workers int, maxAge time.Duration, fetch func() (clusterView, error), probe func(clusterView, string)) *reprobeQueue {
	return &reprobeQueue{workers: workers, maxAge: maxAge, fetch: fetch, probe: probe, queued: map[string]bool{}}
}

func (q *reprobeQueue) add(scopes []string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(scopes) == 0 {
		return
	}
	q.changes++
	for _, s := range scopes {
		if !q.queued[s] {
			q.queued[s] = true
			q.waiting = append(q.waiting, s)
		}
	}
	// A worker ends when nothing waits, so none is left running between changes.
	for n := min(q.workers-q.running, len(q.waiting)); n > 0; n-- {
		q.running++
		go q.work()
	}
}

func (q *reprobeQueue) work() {
	for {
		q.mu.Lock()
		if len(q.waiting) == 0 {
			q.running--
			q.mu.Unlock()
			return
		}
		scope := q.waiting[0]
		q.waiting = q.waiting[1:]
		delete(q.queued, scope)
		q.mu.Unlock()

		view, err := q.current()
		if err != nil {
			q.drop()
			continue
		}
		q.probe(view, scope)
	}
}

// current is the shared view; a failed fetch is shared too, for the same time.
func (q *reprobeQueue) current() (clusterView, error) {
	q.mu.Lock()
	changes := q.changes
	q.mu.Unlock()
	q.viewMu.Lock()
	defer q.viewMu.Unlock()
	if q.viewAt.IsZero() || q.viewChanges < changes || time.Since(q.viewAt) >= q.maxAge {
		q.view, q.viewErr = q.fetch()
		q.viewAt, q.viewChanges = time.Now(), changes
		if q.viewErr != nil {
			log.Printf("[PROBE:CONFIG] immediate re-probe not possible, the regular sweep covers the changed scopes: %v", q.viewErr)
		}
	}
	return q.view, q.viewErr
}

func (q *reprobeQueue) drop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.waiting = nil
	clear(q.queued)
}

func (q *reprobeQueue) idle() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.running == 0 && len(q.waiting) == 0
}
