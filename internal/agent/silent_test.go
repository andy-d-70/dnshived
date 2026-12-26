// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"
	"time"
)

func TestSilentArbiters(t *testing.T) {
	var s silentArbiters
	now := time.Now()
	if s.skip("a", now) {
		t.Fatal("never failed: must be asked")
	}
	s.failed("a", now)
	if !s.skip("a", now.Add(silentFor-time.Millisecond)) || s.skip("b", now) {
		t.Fatal("only the failed one is skipped")
	}
	later := now.Add(silentFor)
	if s.skip("a", later) {
		t.Fatal("after the wait one caller must try again")
	}
	if !s.skip("a", later) {
		t.Fatal("the others keep skipping while it tries")
	}
	s.answered("a")
	if s.skip("a", later) {
		t.Fatal("answered: must be asked")
	}
}
