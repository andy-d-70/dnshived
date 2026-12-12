// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fanout runs stageEverywhere against scripted cores and records what each was asked to do.
func fanout(t *testing.T, answers map[string]string) (calls []string, results []candidateSaveResult) {
	t.Helper()
	var mu sync.Mutex
	nodes := []NodeConfig{{Name: "core-1"}, {Name: "core-2"}, {Name: "core-3"}}
	results = stageEverywhere(nodes, configPushPayload{Author: "ann"}, func(n NodeConfig, body []byte) (int, []byte, error) {
		var p struct {
			OwnOnly bool `json:"own_only"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			t.Error(err)
		}
		mu.Lock()
		calls = append(calls, fmt.Sprintf("%s own=%v", n.Name, p.OwnOnly))
		mu.Unlock()
		a := answers[n.Name]
		switch {
		case a == "down":
			return 0, nil, errors.New("connection refused")
		case strings.Contains(a, `"error"`):
			return 409, []byte(a), nil
		}
		return 200, []byte(a), nil
	})
	if len(calls) > 1 {
		slices.Sort(calls[1:])
	}
	return calls, results
}

func TestStageEverywhere(t *testing.T) {
	t.Parallel()
	const journal, plain, refused = `{"ok":true,"journal":true}`, `{"ok":true}`, `{"error":"conflicting data","code":"conflict"}`
	for name, tc := range map[string]struct {
		answers map[string]string
		calls   []string
		ok      int
	}{
		"journal: one stages, the others save their own": {
			map[string]string{"core-1": journal, "core-2": journal, "core-3": journal},
			[]string{"core-1 own=false", "core-2 own=true", "core-3 own=true"}, 3},
		"no journal: every core gets the whole change": {
			map[string]string{"core-1": plain, "core-2": plain, "core-3": plain},
			[]string{"core-1 own=false", "core-2 own=false", "core-3 own=false"}, 3},
		"refused: nothing is sent on": {
			map[string]string{"core-1": refused}, []string{"core-1 own=false"}, 0},
		"first core down: the next one stages": {
			map[string]string{"core-1": "down", "core-2": journal, "core-3": journal},
			[]string{"core-1 own=false", "core-2 own=false", "core-3 own=true"}, 2},
		"all down": {
			map[string]string{"core-1": "down", "core-2": "down", "core-3": "down"},
			[]string{"core-1 own=false", "core-2 own=false", "core-3 own=false"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			calls, results := fanout(t, tc.answers)
			if name == "all down" {
				slices.Sort(calls)
			}
			ok := 0
			for _, r := range results {
				if r.Node.Name == "" {
					t.Errorf("a result without a node: %+v", results)
				}
				if r.CheckOK {
					ok++
				}
			}
			if !slices.Equal(calls, tc.calls) || ok != tc.ok {
				t.Errorf("calls %v ok %d, want %v ok %d", calls, ok, tc.calls, tc.ok)
			}
		})
	}
}
