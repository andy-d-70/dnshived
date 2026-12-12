// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"reflect"
	"testing"
	"time"
)

type fixedProblems []string

func (f fixedProblems) Problems(time.Time) []string { return f }

func TestStoreProblems_OnlyTroubledStoresAndTheNewestInstance(t *testing.T) {
	replicaMu.Lock()
	saved := replicas
	replicas = map[string]problemSource{}
	replicaMu.Unlock()
	t.Cleanup(func() { replicaMu.Lock(); replicas = saved; replicaMu.Unlock() })

	watchReplica("lease store", fixedProblems{"old"})
	watchReplica("lease store", fixedProblems{"keeps electing a new leader"})
	watchReplica("DNS store", fixedProblems(nil))
	want := map[string][]string{"lease store": {"keeps electing a new leader"}}
	if got := storeProblems(time.Now()); !reflect.DeepEqual(got, want) {
		t.Errorf("storeProblems = %v, want %v", got, want)
	}
}
