// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "testing"

func tree(kv ...any) map[string]any {
	m := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func TestRestageChanges(t *testing.T) {
	before := tree("log_level", "", "reach_targets", []any{}, "scopes", tree("office", tree("vlan", 2.0)))
	cases := []struct {
		name      string
		now, want map[string]any
		ok        bool
		left      int
	}{
		{"another core staged the same value", tree("log_level", "", "reach_targets", []any{"10.0.0.1"}, "scopes", tree("office", tree("vlan", 2.0))),
			tree("log_level", "", "reach_targets", []any{"10.0.0.1"}, "scopes", tree("office", tree("vlan", 2.0))), true, 0},
		{"someone staged a different value on the same item", tree("log_level", "", "reach_targets", []any{"10.0.0.9"}, "scopes", tree("office", tree("vlan", 2.0))),
			tree("log_level", "", "reach_targets", []any{"10.0.0.1"}, "scopes", tree("office", tree("vlan", 2.0))), false, 0},
		{"someone staged another item, ours is still missing", tree("log_level", "debug", "reach_targets", []any{}, "scopes", tree("office", tree("vlan", 2.0))),
			tree("log_level", "debug", "reach_targets", []any{"10.0.0.1"}, "scopes", tree("office", tree("vlan", 2.0))), true, 1},
		{"someone changed inside a scope we replace", tree("log_level", "", "reach_targets", []any{}, "scopes", tree("office", tree("vlan", 3.0))),
			tree("log_level", "", "reach_targets", []any{}, "scopes", tree("office", tree("vlan", 4.0))), false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			left, ok, err := restageChanges(before, c.now, c.want)
			if err != nil {
				t.Fatal(err)
			}
			if ok != c.ok || len(left) != c.left {
				t.Fatalf("ok=%v left=%d (%+v), want ok=%v left=%d", ok, len(left), left, c.ok, c.left)
			}
		})
	}
}

func TestPathsOverlap(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"a", "a", true}, {"a/b", "a", true}, {"a", "a/b", true}, {"ab", "a", false}, {"a/b", "a/c", false}} {
		if got := pathsOverlap(c.a, c.b); got != c.want {
			t.Errorf("pathsOverlap(%q,%q)=%v", c.a, c.b, got)
		}
	}
}
