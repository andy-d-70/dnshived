// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"sync"
	"time"

	"dnshived/internal/dnsrepl"
	"dnshived/internal/loglevel"
)

type problemSource interface {
	Problems(now time.Time) []string
}

var (
	replicaMu sync.Mutex
	replicas  = map[string]problemSource{}
)

// watchReplica adds a replicated store to the status answer; the same name again replaces it.
func watchReplica(name string, r problemSource) {
	replicaMu.Lock()
	defer replicaMu.Unlock()
	replicas[name] = r
	if c, ok := r.(interface{ StartSelfCheck(dnsrepl.CheckOptions) }); ok {
		c.StartSelfCheck(dnsrepl.CheckOptions{})
	}
}

// storeProblems is what is wrong with this core's replicated stores, per store.
func storeProblems(now time.Time) map[string][]string {
	replicaMu.Lock()
	defer replicaMu.Unlock()
	out := map[string][]string{}
	names := make([]string, 0, len(replicas))
	for name := range replicas {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if p := replicas[name].Problems(now); len(p) > 0 {
			out[name] = p
		}
	}
	return out
}

// storeChecks is what the self-check of each replicated store last found.
func storeChecks() map[string]dnsrepl.CheckStatus {
	replicaMu.Lock()
	defer replicaMu.Unlock()
	out := map[string]dnsrepl.CheckStatus{}
	for name, r := range replicas {
		if c, ok := r.(interface{ CheckStatus() dnsrepl.CheckStatus }); ok {
			out[name] = c.CheckStatus()
		}
	}
	return out
}

// problemLog writes down when a store problem appears and when it is gone. It is used by one goroutine only.
type problemLog struct{ since map[string]time.Time }

func (l *problemLog) note(now time.Time, problems map[string][]string) {
	cur := map[string]bool{}
	for store, list := range problems {
		for _, p := range list {
			key := store + ": " + p
			cur[key] = true
			if _, ok := l.since[key]; !ok {
				if l.since == nil {
					l.since = map[string]time.Time{}
				}
				l.since[key] = now
				loglevel.Warnf("[STORE:PROBLEM] %s", key)
			}
		}
	}
	for key, at := range l.since {
		if !cur[key] {
			delete(l.since, key)
			loglevel.Infof("[STORE:CLEARED] %s (after %s)", key, now.Sub(at).Round(time.Second))
		}
	}
}
