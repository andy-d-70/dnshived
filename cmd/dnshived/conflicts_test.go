// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
)

func journalWithScope(t *testing.T) (*cfgJournalRuntime, string, config.Cluster) {
	t.Helper()
	path := writeBaseConfig(t)
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Scopes = officeUpdate("info").Scopes
	c.LocalDomains = []config.LocalDomain{{Name: "demo.lan", Records: []config.LocalDomainHost{{Host: "web", Type: "A", Value: "10.0.0.1"}}}}
	if err := config.Save(path, c); err != nil {
		t.Fatal(err)
	}
	return singleCoreJournal(t, path), path, *c
}

// viewUpdate is what the web sends: the view it read as base, and the changed copy of it.
func viewUpdate(t *testing.T, base config.Cluster, author string, edit func(*config.Cluster)) configUpdate {
	t.Helper()
	b, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var want config.Cluster
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	edit(&want)
	upd := updFrom(want, author)
	parked := want.ParkedScopes
	upd.ParkedScopes = &parked
	tree, err := cfgjournal.Replicated(&base)
	if err != nil {
		t.Fatal(err)
	}
	if upd.Base, err = json.Marshal(tree); err != nil {
		t.Fatal(err)
	}
	return upd
}

// Two operators read the same view; each change alone is fine, together they conflict.
func TestStage_TwoOperatorsCannotBuildAConflict(t *testing.T) {
	for name, tc := range map[string]struct{ first, second func(*config.Cluster) }{
		"CNAME and address under one name": {
			func(c *config.Cluster) {
				c.LocalDomains[0].Records = append(c.LocalDomains[0].Records, config.LocalDomainHost{Host: "shop", Type: "CNAME", Value: "web.demo.lan."})
			},
			func(c *config.Cluster) {
				c.LocalDomains[0].Records = append(c.LocalDomains[0].Records, config.LocalDomainHost{Host: "SHOP", Type: "A", Value: "10.0.0.6"})
			},
		},
		"global and domain CNAME": {
			func(c *config.Cluster) {
				c.GlobalDNSRecords = []config.DNSRecord{{Name: "x.demo.lan", Type: "CNAME", Value: "a.lan"}}
			},
			func(c *config.Cluster) {
				c.LocalDomains[0].Records = append(c.LocalDomains[0].Records, config.LocalDomainHost{Host: "x", Type: "CNAME", Value: "b.lan."})
			},
		},
		"one address reserved twice": {reserve("02:00:00:00:00:01", "192.168.100.10"), reserve("02:00:00:00:00:02", "192.168.100.10")},
	} {
		t.Run(name, func(t *testing.T) {
			j, path, base := journalWithScope(t)
			if status, body := applyCandidateThroughJournal(j, j.dataDir, path, viewUpdate(t, base, "ann", tc.first)); status != http.StatusOK {
				t.Fatalf("first: %d %v", status, body)
			}
			status, body := applyCandidateThroughJournal(j, j.dataDir, path, viewUpdate(t, base, "bob", tc.second))
			out, _ := json.Marshal(body)
			if status == http.StatusOK || !strings.Contains(string(out), "conflicting data") {
				t.Fatalf("second: %d %s", status, out)
			}
		})
	}
}

func reserve(mac, ip string) func(*config.Cluster) {
	return func(c *config.Cluster) {
		sc := c.Scopes["office"]
		sc.Reservations = append(sc.Reservations, config.Reservation{MAC: mac, IP: ip, ID: "r-" + mac[len(mac)-2:]})
		c.Scopes["office"] = sc
	}
}

// A conflict from before the upgrade must not block other changes.
func TestStage_AnExistingConflictDoesNotBlock(t *testing.T) {
	j, path, base := journalWithScope(t)
	base.GlobalDNSRecords = []config.DNSRecord{{Name: "two.lan", Type: "CNAME", Value: "a.lan"}, {Name: "two.lan", Type: "CNAME", Value: "b.lan"}}
	if err := config.Save(path, &base); err != nil {
		t.Fatal(err)
	}
	upd := viewUpdate(t, base, "ann", func(c *config.Cluster) { c.LogLevel = "debug" })
	if status, body := applyCandidateThroughJournal(j, j.dataDir, path, upd); status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
}
