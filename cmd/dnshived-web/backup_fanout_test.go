// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"sync/atomic"
	"testing"
)

func TestCreateBackups(t *testing.T) {
	t.Parallel()
	nodes := []NodeConfig{{Name: "core-1"}, {Name: "core-2"}, {Name: "core-3"}}
	run := func(replicated bool, fail map[string]error) (asked int32, made int, failed []string) {
		var n atomic.Int32
		made, failed = createBackups(nodes, replicated, func(c NodeConfig) error {
			n.Add(1)
			return fail[c.Name]
		})
		return n.Load(), made, failed
	}
	down := errors.New("connection refused")
	if asked, made, _ := run(true, nil); asked != 1 || made != 1 {
		t.Errorf("replicated: asked %d made %d, one core only", asked, made)
	}
	if asked, made, failed := run(true, map[string]error{"core-1": down}); asked != 2 || made != 1 || len(failed) != 1 {
		t.Errorf("replicated, first down: asked %d made %d failed %v", asked, made, failed)
	}
	if asked, made, _ := run(true, map[string]error{"core-1": timeoutErr{}}); asked != 1 || made != 0 {
		t.Errorf("replicated, no answer: asked %d made %d", asked, made)
	}
	if asked, made, failed := run(false, map[string]error{"core-2": down}); asked != 3 || made != 2 || len(failed) != 1 {
		t.Errorf("not replicated: asked %d made %d failed %v", asked, made, failed)
	}
}
