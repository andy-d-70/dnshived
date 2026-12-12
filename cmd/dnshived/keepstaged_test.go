// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"dnshived/internal/config"
)

func guestParked() map[string]config.ScopeConfig {
	return map[string]config.ScopeConfig{"guest": {Parent: "ens19", VLANID: 110, VIP: "192.168.110.1/24",
		DHCPRange: [2]string{"192.168.110.100", "192.168.110.200"}, Gateway: "192.168.110.1", VRRPID: 52, PreferredWorker: config.RoleCore1}}
}

// settingsSave is a request that leaves out the optional fields, as the cluster settings page sent it.
func settingsSave(c config.Cluster) configUpdate {
	upd := updFrom(c, "ann")
	upd.LogLevel = "debug"
	return upd
}

func TestStagedValuesSurviveARequestThatLeavesThemOut(t *testing.T) {
	parked := guestParked()
	for name, journal := range map[string]bool{"journal": true, "no journal": false} {
		t.Run(name, func(t *testing.T) {
			path := writeBaseConfig(t)
			c, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			c.Scopes = officeUpdate("info").Scopes
			if err := config.Save(path, c); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			var j *cfgJournalRuntime
			if journal {
				j = singleCoreJournal(t, path)
				dir = j.dataDir
			}
			apply := func(upd configUpdate) {
				t.Helper()
				var status int
				var body any
				if journal {
					status, body = applyCandidateThroughJournal(j, dir, path, upd)
				} else {
					status, body = applyCandidateUpdate(dir, path, upd)
				}
				if status != http.StatusOK {
					t.Fatalf("%d %v", status, body)
				}
			}
			staged := func() *config.Cluster {
				t.Helper()
				if journal {
					cfgWriteMu.Lock()
					defer cfgWriteMu.Unlock()
					cand, _, _, err := j.candidateLocked(dir)
					if err != nil {
						t.Fatal(err)
					}
					return cand
				}
				cand, _, err := loadCandidateConfig(dir)
				if err != nil {
					t.Fatal(err)
				}
				return cand
			}

			first := updFrom(*c, "ann")
			first.ParkedScopes = &parked
			first.Access = json.RawMessage(`{"mode":"report"}`)
			apply(first)
			apply(settingsSave(*staged()))
			got := staged()
			if len(got.ParkedScopes) != 1 || got.Access == nil || got.LogLevel != "debug" {
				t.Fatalf("parked %d, access %v, log %q: the staged values must stay", len(got.ParkedScopes), got.Access, got.LogLevel)
			}

			// Staged "enable" of the parked scope, then the same save: not refused, nothing parked again.
			enable := updFrom(*got, "ann")
			enable.Scopes = map[string]config.ScopeConfig{"office": got.Scopes["office"], "guest": parked["guest"]}
			none := map[string]config.ScopeConfig{}
			enable.ParkedScopes = &none
			apply(enable)
			apply(settingsSave(*staged()))
			if got := staged(); len(got.ParkedScopes) != 0 || len(got.Scopes) != 2 {
				t.Fatalf("scopes %d parked %d", len(got.Scopes), len(got.ParkedScopes))
			}
		})
	}
}
