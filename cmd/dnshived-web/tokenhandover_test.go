// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
)

func TestReplacementToken(t *testing.T) {
	t.Parallel()

	tokens := func(a, b string) []config.APIToken {
		return []config.APIToken{{Name: "admin", Token: a}, {Name: "other", Token: b}}
	}
	for _, c := range []struct {
		name         string
		staged       []config.APIToken
		cur, wantNew string
	}{
		{"own token replaced", tokens("new", "x"), "old", "new"},
		{"another token replaced", tokens("old", "y"), "old", ""},
		{"own token removed", tokens("old", "x")[1:], "old", ""},
		{"not a cluster token", tokens("new", "x"), "unknown", ""},
	} {
		if got := replacementToken(tokens("old", "x"), c.staged, c.cur); got != c.wantNew {
			t.Errorf("%s: %q, want %q", c.name, got, c.wantNew)
		}
	}
}

func TestWithWebToken(t *testing.T) {
	t.Parallel()

	cfg := &WebConfig{SelfAdminToken: "old", Nodes: []NodeConfig{{Name: "core-1", AdminToken: "old"}, {Name: "core-2", AdminToken: "else"}}}
	out := withWebToken(cfg, "old", "new")

	if out.SelfAdminToken != "new" || out.Nodes[0].AdminToken != "new" || out.Nodes[1].AdminToken != "else" {
		t.Errorf("out = %+v", out)
	}
	if cfg.Nodes[0].AdminToken != "old" {
		t.Error("the live list was changed")
	}
}
