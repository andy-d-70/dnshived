// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStatsPageJoinsBothRelays(t *testing.T) {
	var dns statsDNS
	var dhcp statsDHCP
	if err := json.Unmarshal([]byte(`{"available":true,"vlans":{"v10":{"queries":5},"v20":{"queries":1,"rate_limited":3}}}`), &dns); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"ok":true,"counters":{"RequestsSeen":4},"vlans":{"v10":{"requests_seen":4,"drops":{"rate_limited":2,"gate_closed":9},"server":{"pool":100,"active":7,"naks":1,"last_refusal":"<bad>"}},"v30":{"requests_seen":0}}}`), &dhcp); err != nil {
		t.Fatal(err)
	}
	rows := ifaceRows("core-1", "node-core", "", dns, dhcp)
	got := map[string]statsIfaceRow{}
	for _, r := range rows {
		got[r.Name] = r
	}
	if len(rows) != 2 || got["v10"].Why != "rate_limited 2" || got["v10"].Scope.Active != 7 || got["v10"].Dropped != 2 || got["v10"].Elsewhere != 9 || got["v10"].trouble != 3 || got["v20"].trouble != 3 {
		t.Fatalf("%+v", rows)
	}
	if only := ifaceRows("core-1", "node-core", "v2", dns, dhcp); len(only) != 1 || only[0].Name != "v20" {
		t.Fatalf("filtered: %+v", only)
	}
	var b strings.Builder
	data := statsPageData{Cores: []statsCoreRow{{Node: "core-1", DNS: dns, DHCP: dhcp}}, Rows: rows, Matched: len(rows)}
	if err := statsTmpl.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<bad>") || !strings.Contains(b.String(), "7 / 100") {
		t.Fatal("page content")
	}
}
