// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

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
