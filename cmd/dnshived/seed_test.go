// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"
	"time"

	"dnshived/internal/cluster"
)

func TestSeedSource_HighestAuthoritativeMapWithOwners(t *testing.T) {
	peers := []cluster.PeerDesired{
		{Role: "core-2", Generation: 9, Authoritative: false, Owners: map[string]string{"a": "core-2"}},
		{Role: "core-3", Generation: 7, Authoritative: true, Owners: map[string]string{"a": "core-3"}},
		{Role: "core-1", Generation: 8, Authoritative: true, Owners: map[string]string{"a": "core-1"}},
		{Role: "core-4", Generation: 12, Authoritative: true},
	}
	owners, from, gen, ok := seedSource(peers)
	if !ok || from != "core-1" || gen != 8 || owners["a"] != "core-1" {
		t.Fatalf("got %v %q %d %v", owners, from, gen, ok)
	}
	if _, _, _, ok := seedSource([]cluster.PeerDesired{{Role: "core-2", Authoritative: false, Owners: map[string]string{"a": "core-2"}}}); ok {
		t.Fatal("a non-authoritative map is no seed")
	}
}

func TestWaitObservedOnce_ReturnsWhenObservedOrAtTheLimit(t *testing.T) {
	calls := 0
	start := time.Now()
	waitObservedOnce(func() bool { calls++; return calls >= 3 }, time.Second, time.Millisecond)
	if calls != 3 || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("returned after %d checks, %s", calls, time.Since(start))
	}
	start = time.Now()
	waitObservedOnce(func() bool { return false }, 30*time.Millisecond, 5*time.Millisecond)
	if d := time.Since(start); d < 30*time.Millisecond || d > 300*time.Millisecond {
		t.Fatalf("limit not kept: %s", d)
	}
}
