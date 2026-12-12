// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestStage_ARefusedEntryIsKeptAndExplained(t *testing.T) {
	for name, tc := range map[string]struct {
		first, second func(*config.Cluster)
		message       string
	}{
		"same setting": {
			func(c *config.Cluster) { c.LogLevel = "debug" },
			func(c *config.Cluster) { c.LogLevel = "warning" },
			"someone else changed",
		},
		"reservation in a removed scope": {
			func(c *config.Cluster) { delete(c.Scopes, "office") },
			reserve("02:00:00:00:00:02", "192.168.100.30"),
			"removed by someone else",
		},
		"record in a removed domain": {
			func(c *config.Cluster) { c.LocalDomains = nil },
			func(c *config.Cluster) {
				c.LocalDomains[0].Records = append(c.LocalDomains[0].Records, config.LocalDomainHost{Host: "late", Type: "A", Value: "10.0.0.9"})
			},
			"removed by someone else",
		},
	} {
		t.Run(name, func(t *testing.T) {
			j, path, base := journalWithScope(t)
			if status, body := applyCandidateThroughJournal(j, j.dataDir, path, viewUpdate(t, base, "ann", tc.first)); status != http.StatusOK {
				t.Fatalf("first: %d %v", status, body)
			}
			status, body := applyCandidateThroughJournal(j, j.dataDir, path, viewUpdate(t, base, "bob", tc.second))
			out, _ := json.Marshal(body)
			if status != http.StatusConflict || !strings.Contains(string(out), tc.message) {
				t.Fatalf("second: %d %s", status, out)
			}
			if kept := conflictsKept(t, &testCore{j: j}); kept == 0 {
				t.Errorf("bob's input was not kept: %s", out)
			}
		})
	}
}
