// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"testing"
	"time"

	"dnshived/internal/auth"
	"dnshived/internal/config"
)

// A core that was away must refuse what was removed, accept what was added, and not bring a revoked token back.
func TestTokenList_ReturningCore(t *testing.T) {
	t.Parallel()

	token := func(v string) config.APIToken { return config.APIToken{Name: v, Token: v, Role: "admin"} }
	old := &config.Cluster{PSK: "k", BackupPassword: "a", APITokens: []config.APIToken{token("keep"), token("leaked")}}
	now := &config.Cluster{PSK: "k", BackupPassword: "b", APITokens: []config.APIToken{token("keep"), token("fresh")}}

	doc, changed := tokenListAfter(nil, old, now)
	if !changed {
		t.Fatal("the change was not noticed")
	}
	raw, _ := json.Marshal(doc) // as the journal gives it back
	var stored map[string]any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}

	list, differs := parseTokenList(stored, old)
	if !list.Revoked[tokenHash("k", "leaked")] || list.Added[tokenHash("k", "fresh")].Role != "admin" || len(differs) != 3 {
		t.Errorf("returning core: revoked %v, added %v, differs %q", list.Revoked, list.Added, differs)
	}
	if _, differs := parseTokenList(stored, now); len(differs) != 0 {
		t.Errorf("a current core differs: %q", differs)
	}

	back, _ := tokenListAfter(stored, now, old)
	if list, _ := parseTokenList(back, old); !list.Revoked[tokenHash("k", "leaked")] {
		t.Error("a revoked token came back")
	}
}

// The sender of a commit may use the token the commit removes: a core still waiting for it must let it in.
func TestDeferRevocations(t *testing.T) {
	t.Parallel()

	own := []config.APIToken{{Name: "web", Token: "old", Role: "admin"}}
	start := time.Now()
	seen := map[string]time.Time{}
	for name, tc := range map[string]struct {
		waiting bool
		after   time.Duration
		revoked bool
	}{
		"commit still to come": {true, time.Second, false},
		"nothing to commit":    {false, time.Second, true},
		"waited too long":      {true, revokeWait, true},
	} {
		list := &auth.List{Revoked: map[string]bool{"old": true}, Hash: func(v string) string { return v }}
		seen["old"] = start
		deferRevocations(list, own, tc.waiting, seen, start.Add(tc.after))
		if list.Revoked["old"] != tc.revoked {
			t.Errorf("%s: revoked=%v", name, list.Revoked["old"])
		}
	}
}

// Hashes made with an old cluster key must not be read under the new one.
func TestTokenList_KeyChange(t *testing.T) {
	t.Parallel()

	cluster := func(psk string, tokens ...string) *config.Cluster {
		c := &config.Cluster{PSK: psk}
		for _, v := range tokens {
			c.APITokens = append(c.APITokens, config.APIToken{Name: v, Token: v, Role: "admin"})
		}
		return c
	}
	doc, _ := tokenListAfter(nil, cluster("old", "a"), cluster("old", "b"))

	if list, differs := parseTokenList(doc, cluster("new", "b")); len(list.Added)+len(list.Revoked)+len(differs) != 0 {
		t.Errorf("old list read under a new key: %v %v %q", list.Added, list.Revoked, differs)
	}
	next, _ := tokenListAfter(doc, cluster("new", "b"), cluster("new", "c"))
	if list, _ := parseTokenList(next, cluster("new", "c")); len(list.Added) != 1 || len(list.Revoked) != 1 {
		t.Errorf("the first change under the new key: %v %v", list.Added, list.Revoked)
	}
}
