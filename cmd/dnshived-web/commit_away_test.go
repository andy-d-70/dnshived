// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestCommitOnCores_Away(t *testing.T) {
	t.Parallel()

	nodes := []NodeConfig{{Name: "core-1"}, {Name: "core-2"}}
	for name, tc := range map[string]struct {
		answer string
		warned bool
	}{
		"a core was not reached": {`{"ok":true,"away":["core-3"]}`, true},
		"every core reached":     {`{"ok":true}`, false},
	} {
		out := commitOnCores(nodes, func(NodeConfig) (int, []byte, error) {
			return http.StatusOK, []byte(tc.answer), nil
		})
		if got := strings.Contains(awayWarning(out.Away), "core-3"); got != tc.warned {
			t.Errorf("%s: warned=%v, want %v", name, got, tc.warned)
		}
	}
}
