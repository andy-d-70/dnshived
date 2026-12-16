package main

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/vlanseen"
)

func TestVLANsSeenPart(t *testing.T) {
	for _, part := range []bool{true, false} {
		w := httptest.NewRecorder()
		renderTemplate(w, vlansSeenTmpl, vlansSeenData{Part: part, Rows: []vlansSeenRow{{Host: "p", AddURL: "/scopes/wizard?vlan_id=120"}}}, "t")
		b := w.Body.String()
		if !strings.Contains(b, "Add a scope") || strings.Contains(b, "<title>") == part || strings.Contains(b, "back to Probes") == part {
			t.Errorf("part=%v:\n%.600s", part, b)
		}
	}
}

func TestVLANsSeenFilter(t *testing.T) {
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{
		"office": {Parent: "trunk2", VLANID: 120},
		"staged": {Parent: "trunk1", VLANID: 130, DNSMasqDisabled: true},
	}}
	seen := []vlanseen.Seen{{VLAN: 120, Interface: "trunk2"}, {VLAN: 130, Interface: "trunk1"}, {VLAN: 140, Interface: "trunk1"}}
	rows := vlansSeenRows(c, "p", seen, time.Now())
	for i, want := range []bool{true, false, false} {
		if rows[i].Served != want {
			t.Errorf("VLAN %d served = %v, want %v", rows[i].VLAN, rows[i].Served, want)
		}
	}
	if got := vlansSeenTrunks(rows); !slices.Equal(got, []string{"trunk1", "trunk2"}) {
		t.Errorf("trunks %q", got)
	}
	for _, part := range []bool{true, false} {
		w := httptest.NewRecorder()
		renderTemplate(w, vlansSeenTmpl, vlansSeenData{Part: part, Rows: rows, Trunks: vlansSeenTrunks(rows)}, "t")
		b := w.Body.String()
		if strings.Contains(b, "window.dnshivedVLANs") == part {
			t.Errorf("part=%v: the filter script belongs to the page, not to the fragment", part)
		}
		for _, want := range []string{`data-vtrunk="trunk2"`, `data-vlan="120" data-trunk="trunk2" data-text="office" data-served>`} {
			if !strings.Contains(b, want) {
				t.Errorf("part=%v: %s is missing", part, want)
			}
		}
	}
}

func TestVLANsSeenServedMatchesTheTrunk(t *testing.T) {
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {Parent: "trunk1", VLANID: 120}, "av": {Parent: "trunk2", VLANID: 130}}}
	seen := []vlanseen.Seen{{VLAN: 120, Interface: "trunk1"}, {VLAN: 120, Interface: "trunk2"}, {VLAN: 120, Interface: "eth7"}}
	rows := vlansSeenRows(c, "p", seen, time.Now())
	for i, want := range []bool{true, false, true} {
		if rows[i].Served != want {
			t.Errorf("VLAN 120 on %s: served = %v, want %v", rows[i].Interface, rows[i].Served, want)
		}
	}
}
