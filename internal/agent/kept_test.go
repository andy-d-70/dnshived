// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import "testing"

func TestNotKeptRefusal(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	a := &Agent{dataDir: dir, relayAuthorized: map[string]bool{}}
	if why := a.notKeptRefusal("lab", 3); why != "" {
		t.Fatalf("without a list the core behaves as before, got %q", why)
	}

	a.keepScope("office")
	a.kept.known = true
	if err := a.kept.save(dir); err != nil {
		t.Fatal(err)
	}

	restarted := &Agent{dataDir: dir, relayAuthorized: map[string]bool{}}
	for _, tc := range []struct {
		scope   string
		cores   int
		refused bool
	}{
		{"office", 3, false},
		{"lab", 3, true},
		{"lab", 2, false},
	} {
		if got := restarted.notKeptRefusal(tc.scope, tc.cores) != ""; got != tc.refused {
			t.Errorf("%s with %d cores: refused=%v, want %v", tc.scope, tc.cores, got, tc.refused)
		}
	}

	restarted.forgetScope("office")
	if restarted.notKeptRefusal("office", 3) == "" {
		t.Error("a network another server took must not be taken back")
	}
}
