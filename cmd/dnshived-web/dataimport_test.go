// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"
)

func TestImportNotice(t *testing.T) {
	if n := noticeFor(importState{}); n != nil {
		t.Fatalf("nothing to say: %+v", n)
	}
	n := noticeFor(importState{Phase: "waiting", Reason: "set a backup password first", Entries: 118789, Seconds: 17.8})
	if n.Class != "warn" || n.Estimate != "about 18 s for 118,789 entries" || !strings.Contains(n.Detail, "backup password") {
		t.Fatalf("waiting: %+v", n)
	}
	if n := noticeFor(importState{Phase: "done", Entries: 4809, Seconds: 0.77}); !n.Done || n.Detail != "4,809 entries moved in 0.8 s; a backup from before is on every core." {
		t.Fatalf("done: %+v", n)
	}
	if n := noticeFor(importState{Phase: "failed", Reason: "verification: core-3: holds another configuration"}); !n.Failed || n.Class != "crit" {
		t.Fatalf("failed: %+v", n)
	}
}
