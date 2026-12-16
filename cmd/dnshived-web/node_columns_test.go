// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"strings"
	"testing"
)

func TestOverviewNodeColumnsAreResizable(t *testing.T) {
	src, err := os.ReadFile("status.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, w := range []string{"var(--nc0,41%)", "var(--nc1,25%)", "var(--nc2,17%)", "var(--nc3,17%)", "nodeColumnsScriptHTML"} {
		if !strings.Contains(s, w) {
			t.Errorf("status.go does not contain %q", w)
		}
	}
	if got := strings.Count(s, `<span class="col-grip"`); got != 3 {
		t.Errorf("%d column grips, want one per inner border (3)", got)
	}
}
