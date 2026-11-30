// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"
	"time"
)

func footerRow(name, state string, up bool) statusRow {
	r := statusRow{Node: NodeConfig{Name: name}, Nickname: name, FetchedAt: time.Unix(1000, 0)}
	if !up {
		r.FetchError = "timeout"
		return r
	}
	rev := int64(41)
	r.Status = nodeStatus{Role: "core-1", State: state, ConfigRevision: &rev}
	r.HasSystem = true
	r.System = systemInfo{UptimeSec: 3 * 3600, LoadAvg1: 0.4}
	return r
}

func TestBuildFooter_Level(t *testing.T) {
	now := time.Unix(1005, 0)
	fresh := &footerAttn{At: now.Add(-10 * time.Second)}
	tests := []struct {
		name      string
		rows      []statusRow
		att       *footerAttn
		wantLevel string
		wantState string
	}{
		{"all stable", []statusRow{footerRow("a", "STABLE", true), footerRow("b", "STABLE", true), footerRow("c", "STABLE", true)}, nil, "ok", "STABLE"},
		{"one node settling", []statusRow{footerRow("a", "STABLE", true), footerRow("b", "STABLE", true), footerRow("c", "SETTLING", true)}, nil, "warn", "DEGRADED"},
		{"one node down", []statusRow{footerRow("a", "STABLE", true), footerRow("b", "STABLE", true), footerRow("c", "", false)}, nil, "warn", "DEGRADED"},
		{"majority down", []statusRow{footerRow("a", "STABLE", true), footerRow("b", "", false), footerRow("c", "", false)}, nil, "crit", "DEGRADED"},
		{"no rows", nil, nil, "crit", "NO NODES"},
		{"all unreachable", []statusRow{footerRow("a", "", false)}, nil, "crit", "NO NODES"},
		{"fresh warnings lift ok to warn", []statusRow{footerRow("a", "STABLE", true)}, &footerAttn{Warnings: 2, At: fresh.At}, "warn", "STABLE"},
		{"fresh alerts make it crit", []statusRow{footerRow("a", "STABLE", true)}, &footerAttn{Alerts: 1, At: fresh.At}, "crit", "STABLE"},
		{"old counts are ignored", []statusRow{footerRow("a", "STABLE", true)}, &footerAttn{Alerts: 3, At: now.Add(-2 * footerAttnMaxAge)}, "ok", "STABLE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildFooter(tt.rows, tt.att, now)
			if got.Level != tt.wantLevel || got.State != tt.wantState {
				t.Errorf("level/state = %s/%s, want %s/%s", got.Level, got.State, tt.wantLevel, tt.wantState)
			}
		})
	}
}

func TestBuildFooter_NodesRevisionAndAge(t *testing.T) {
	rows := []statusRow{footerRow("b", "STABLE", true), footerRow("a", "STABLE", true), footerRow("z", "", false)}
	got := buildFooter(rows, nil, time.Unix(1007, 0))
	if len(got.Nodes) != 3 || got.Nodes[0].Name != "a" || got.Nodes[2].Name != "z" {
		t.Fatalf("nodes must be sorted by name: %+v", got.Nodes)
	}
	if got.Nodes[0].Uptime != "3h 0m" || got.Nodes[0].Load != "0.40" || !got.Nodes[0].Up {
		t.Errorf("node a = %+v", got.Nodes[0])
	}
	if got.Nodes[2].Up {
		t.Error("an unreachable node must not be marked up")
	}
	if got.Revision != 41 {
		t.Errorf("revision = %d, want 41", got.Revision)
	}
	if got.AgeSec != 7 {
		t.Errorf("age = %d, want 7", got.AgeSec)
	}
}

func TestFooterEvent(t *testing.T) {
	if got := footerEvent(nil); got != "" {
		t.Errorf("no events must give an empty string, got %q", got)
	}
	got := footerEvent([]logRow{{Time: "11-17 10:53:29", Prefix: "PROBE:DHCP_OK", Message: "scope-002 recovered"}})
	if got != "10:53 PROBE:DHCP_OK scope-002 recovered" {
		t.Errorf("got %q", got)
	}
	long := footerEvent([]logRow{{Time: "11-17 10:53:29", Message: strings.Repeat("x", 500)}})
	if len(long) > 130 {
		t.Errorf("a long event must be cut, got %d bytes", len(long))
	}
}

func TestFooterHTML_StaticAndEscapedByConstruction(t *testing.T) {
	for _, want := range []string{`id="appfoot"`, `data-cs="stale"`, `textContent`, `/api/footer`} {
		if !strings.Contains(footerHTML, want) {
			t.Errorf("footer markup lacks %q", want)
		}
	}
	if strings.Contains(footerHTML, "innerHTML") {
		t.Error("the footer script must set text only, never innerHTML")
	}
}

func TestFooterInvalidate(t *testing.T) {
	footerCache.mu.Lock()
	footerCache.body, footerCache.at = []byte("x"), time.Now()
	footerCache.mu.Unlock()
	footerInvalidate()
	footerCache.mu.Lock()
	defer footerCache.mu.Unlock()
	if footerCache.body != nil {
		t.Error("the cached answer must be gone")
	}
}

func TestBuildFooter_DHCPClients(t *testing.T) {
	now := time.Unix(1005, 0)
	mk := func(role string, active, reserved int) statusRow {
		r := footerRow(role, "STABLE", true)
		r.Status.Role = role
		r.Status.DHCPActive, r.Status.DHCPReserved = &active, &reserved
		return r
	}
	d := buildFooter([]statusRow{mk("core-1", 40, 12), mk("core-2", 30, 12), mk("core-3", 5, 12)}, nil, now)
	if d.DHCP == nil || d.DHCP.Active != 75 || d.DHCP.Reserved != 12 {
		t.Errorf("active leases are summed over the cores, the reservations are the configuration's: %+v", d.DHCP)
	}
	old := buildFooter([]statusRow{footerRow("core-1", "STABLE", true)}, nil, now)
	if old.DHCP != nil {
		t.Errorf("a daemon without the fields shows no readout: %+v", old.DHCP)
	}
	probe := mk("probe", 9, 9)
	if d := buildFooter([]statusRow{probe}, nil, now); d.DHCP != nil {
		t.Error("only cores count")
	}
	if !strings.Contains(footerHTML, `id="ft-dhcp"`) || !strings.Contains(footerHTML, "dh.active") {
		t.Error("the footer shows the readout")
	}
}

func TestBuildFooter_OSAndFeatures(t *testing.T) {
	r := footerRow("a", "STABLE", true)
	r.Status.OS = "rocky-10.3"
	r.Status.Features = &nodeFeatures{Journal: true, LeaseStore: true, OwnDHCPScopes: 2}
	old := footerRow("b", "STABLE", true)
	got := buildFooter([]statusRow{r, old}, nil, time.Unix(1007, 0))
	a, b := got.Nodes[0], got.Nodes[1]
	if a.OS != "rocky-10.3" || strings.Join(a.Features, ",") != "journal,lease-store,own-dhcp" || a.OwnDHCP != 2 {
		t.Errorf("node a = %+v", a)
	}
	if b.OS != "" || b.Features != nil {
		t.Errorf("an older daemon reports neither: %+v", b)
	}
}
