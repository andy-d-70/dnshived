// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"sync"
	"time"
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
