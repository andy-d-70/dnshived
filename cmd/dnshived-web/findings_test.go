// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"strings"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/relayrender"
)

func findingsConfig() config.Cluster {
	return config.Cluster{
		OwnServers:    true,
		ScopeDefaults: &config.ScopeDefaults{Upstream: []string{"192.0.2.53", "resolver.example"}},
		Scopes: map[string]config.ScopeConfig{"office": {
			VIP: "10.1.0.1/24", Gateway: "10.1.0.254", DHCPRange: [2]string{"10.1.0.100", "10.1.0.200"},
			Reservations: []config.Reservation{
				{MAC: "02:00:00:00:00:01", IP: "10.1.0.20"},
				{MAC: "02:00:00:00:00:02", IP: "10.1.0.20"},
			},
		}},
	}
}

func TestWithoutFindingLeavesTheSourceAlone(t *testing.T) {
	c := findingsConfig()
	found := relayrender.Findings(c)
	if len(found) != 2 {
		t.Fatalf("findings %+v", found)
	}
	for _, f := range found {
		next, err := withoutFinding(c, f)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(relayrender.Findings(next)); got != 1 {
			t.Fatalf("%s: %d findings left", f.Entry(), got)
		}
	}
	if len(c.Scopes["office"].Reservations) != 2 || len(c.ScopeDefaults.Upstream) != 2 {
		t.Fatal("the source was changed")
	}
}

func TestFindingRowsMarkStaged(t *testing.T) {
	live := findingsConfig()
	f := relayrender.Findings(live)[0]
	next, err := withoutFinding(live, f)
	if err != nil {
		t.Fatal(err)
	}
	rows := findingRows(live, next)
	if len(rows) != 2 || !rows[0].Staged || rows[1].Staged {
		t.Fatalf("rows %+v", rows)
	}
	var out bytes.Buffer
	if err := findingsTmpl.Execute(&out, findingsPageData{Rows: rows}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "in Pending changes") || !strings.Contains(out.String(), `value="leave"`) {
		t.Fatal("page lacks the staged mark or the choice")
	}
}

// Without the placement script a row menu stays invisible when opened.
func TestShelfPageLoadsTheMenuScript(t *testing.T) {
	var out bytes.Buffer
	if err := shelfPageTmpl.Execute(&out, shelfPageData{Entries: []shelfEntry{{Res: config.Reservation{MAC: "02:00:00:00:00:01"}}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "m.setAttribute('data-placed','')") {
		t.Fatal("the Actions menu has no placement script")
	}
}
