// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package devices

import (
	"testing"
	"time"

	"dnshived/internal/config"
)

func TestDiscardKeepsAndPruneRemovesAfter90Days(t *testing.T) {
	s := open(t)
	now := time.Now()
	ops, ans, err := Plan(s.s.View(), Request{Author: "a", Scopes: []string{"office"},
		Discard: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.1.0.20"}}}, now)
	if err != nil || ans.Done != 1 {
		t.Fatal(ans, err)
	}
	s.commit(ops)
	kept, err := KeptEntries(s.s.View(), 10)
	if err != nil || len(kept) != 1 || kept[0].Reason != "left out" || kept[0].ID == "" {
		t.Fatalf("kept %+v %v", kept, err)
	}
	if got := Prune(s.s.View(), now.Add(KeptFor-time.Hour)); len(got) != 0 {
		t.Fatalf("pruned early: %d", len(got))
	}
	s.commit(Prune(s.s.View(), now.Add(KeptFor+time.Hour)))
	if kept, err := KeptEntries(s.s.View(), 10); err != nil || len(kept) != 0 {
		t.Fatalf("kept %+v %v", kept, err)
	}
}
