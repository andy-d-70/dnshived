// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package webauth

import (
	"slices"
	"testing"
)

func TestIgnoredVLANsReplicate(t *testing.T) {
	a := &Store{Version: 1, Users: []User{}}
	SetIgnored(a, 30, true)
	SetIgnored(a, 10, true)
	SetIgnored(a, 10, true)
	if got := a.Ignored(); !slices.Equal(got, []int{10, 30}) {
		t.Fatalf("Ignored = %v", got)
	}
	items, err := a.Items()
	if err != nil {
		t.Fatal(err)
	}
	b, err := a.WithItems(items)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Ignored(); !slices.Equal(got, []int{10, 30}) {
		t.Fatalf("after items: %v", got)
	}
	older := &Store{Version: 2, Users: []User{}}
	b.Install(older)
	if got := b.Ignored(); !slices.Equal(got, []int{10, 30}) {
		t.Fatalf("an older instance's document cleared the list: %v", got)
	}
	cleared := &Store{Version: 3, Users: []User{}}
	cleared.IgnoredVLANs = &[]int{}
	raw, err := cleared.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	b.Install(parsed)
	if got := b.Ignored(); len(got) != 0 {
		t.Fatalf("an emptied list was not taken over: %v", got)
	}
}
