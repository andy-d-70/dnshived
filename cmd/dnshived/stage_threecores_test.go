// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/dnsrepl"
)

// The web stages a change on one core and then asks the others to save their own fields. No core may refuse, and
// all of them must show the same pending change.
func TestStage_OneCoreStagesTheOthersSaveTheirOwn(t *testing.T) {
	cores := threeCores(t)
	var lead *testCore
	for _, c := range cores {
		if c.j.node.Role() == dnsrepl.Leader {
			lead = c
		}
	}
	for round := range 12 {
		base, err := config.Load(lead.j.path)
		if err != nil {
			t.Fatal(err)
		}
		cfgWriteMu.Lock()
		if cand, _, exists, cerr := lead.j.candidateLocked(lead.j.dataDir); cerr != nil {
			t.Fatal(cerr)
		} else if exists {
			base = cand
		}
		cfgWriteMu.Unlock()
		upd := viewUpdate(t, *base, "ann", func(c *config.Cluster) {
			c.GlobalDNSRecords = append(c.GlobalDNSRecords, config.DNSRecord{Name: fmt.Sprintf("h%d.lan", round), Type: "A", Value: "10.0.0.9"})
			c.LocalDomains = append(c.LocalDomains, config.LocalDomain{Name: fmt.Sprintf("d%d.lan", round)})
		})
		status, body := applyCandidateThroughJournal(lead.j, lead.j.dataDir, lead.j.path, upd)
		out, _ := json.Marshal(body)
		if status != http.StatusOK || !strings.Contains(string(out), `"journal":true`) {
			t.Fatalf("round %d, first core: %d %s", round, status, out)
		}
		upd.OwnOnly = true
		for _, c := range cores {
			if c == lead {
				continue
			}
			if status, body := applyCandidateThroughJournal(c.j, c.j.dataDir, c.j.path, upd); status != http.StatusOK {
				t.Fatalf("round %d, other core: %d %v", round, status, body)
			}
		}
	}
	if kept := conflictsKept(t, lead); kept != 0 {
		t.Errorf("%d refused writes in the conflict log", kept)
	}
	for i, c := range cores {
		deadline := time.Now().Add(10 * time.Second)
		for {
			cfgWriteMu.Lock()
			cand, _, _, err := c.j.candidateLocked(c.j.dataDir)
			cfgWriteMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if cand != nil && len(cand.GlobalDNSRecords) == 12 && len(cand.LocalDomains) == 12 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("core %d does not show all twelve changes", i+1)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// conflictsKept counts the refused writes this core's journal holds.
func conflictsKept(t *testing.T, c *testCore) int {
	t.Helper()
	recs, err := cfgjournal.Since(c.j.store.View(), 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if strings.HasPrefix(r.Doc, cfgjournal.ConflictDoc("")) {
			n++
		}
	}
	return n
}
