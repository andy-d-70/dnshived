// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A change to hundreds of scopes must not become hundreds of simultaneous re-checks, each fetching everything.
func TestReprobeQueue_BoundedAndSharesOneFetch(t *testing.T) {
	var fetches, running, peak atomic.Int32
	var mu sync.Mutex
	done := map[string]int{}
	var wg sync.WaitGroup
	wg.Add(666)
	q := newReprobeQueue(16, time.Hour,
		func() (clusterView, error) { fetches.Add(1); return clusterView{}, nil },
		func(_ clusterView, scope string) {
			n := running.Add(1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			time.Sleep(time.Millisecond)
			mu.Lock()
			done[scope]++
			mu.Unlock()
			running.Add(-1)
			wg.Done()
		})
	var scopes []string
	for i := range 666 {
		scopes = append(scopes, fmt.Sprintf("s-%03d", i))
	}
	q.add(scopes)
	q.add(scopes[600:]) // already waiting: not queued twice
	wg.Wait()
	if len(done) != 666 || peak.Load() > 16 || fetches.Load() > 2 {
		t.Fatalf("%d scopes checked, %d at once, %d fetches", len(done), peak.Load(), fetches.Load())
	}
	for s, n := range done {
		if n != 1 {
			t.Errorf("%s checked %d times", s, n)
		}
	}
	// the workers ended; a later change starts them again
	wg.Add(1)
	q.add([]string{"later"})
	wg.Wait()
}

func TestReprobeQueue_AFailedFetchDoesNotRepeatPerScope(t *testing.T) {
	var fetches, probes atomic.Int32
	q := newReprobeQueue(16, time.Hour,
		func() (clusterView, error) { fetches.Add(1); return clusterView{}, errors.New("no core answered") },
		func(clusterView, string) { probes.Add(1) })
	var scopes []string
	for i := range 200 {
		scopes = append(scopes, fmt.Sprintf("s-%03d", i))
	}
	q.add(scopes)
	deadline := time.Now().Add(5 * time.Second)
	for !q.idle() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !q.idle() || fetches.Load() != 1 || probes.Load() != 0 {
		t.Fatalf("idle=%v, %d fetches, %d probes", q.idle(), fetches.Load(), probes.Load())
	}
}
