package main

import (
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/vlanseen"
)

func TestVLANsSeenRowsOfferOnlyUnusedVLANs(t *testing.T) {
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {Parent: "ens19", VLANID: 30}}}
	now := time.Unix(1_800_000_000, 0)
	seen := []vlanseen.Seen{
		{VLAN: 30, Interface: "t1", Last: now.Unix(), Subnets: []vlanseen.Subnet{{CIDR: "10.20.30.0/24"}}},
		{VLAN: 41, Interface: "t1", Last: now.Add(-3 * time.Hour).Unix(), Subnets: []vlanseen.Subnet{{CIDR: "10.20.41.0/24", Source: "dhcp"}}},
		{VLAN: 77, Interface: "t1", Last: now.Add(-3 * 24 * time.Hour).Unix()},
	}
	rows := vlansSeenRows(c, "probe", seen, now)
	if rows[0].Used != "office" || rows[0].AddURL != "" {
		t.Fatalf("a VLAN with a scope offers no button: %+v", rows[0])
	}
	if rows[1].AddURL != "/scopes/wizard?subnet=10.20.41.0%2F24&vlan_id=41" || rows[1].LastAge != "3 h ago" {
		t.Fatalf("%+v", rows[1])
	}
	if rows[2].AddURL != "/scopes/wizard?vlan_id=77" || rows[2].LastAge != "3 d ago" {
		t.Fatalf("%+v", rows[2])
	}
	var b strings.Builder
	if err := vlansSeenTmpl.ExecuteTemplate(&b, "vlans-seen", vlansSeenData{Rows: rows, Errs: []string{"<x>"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<x>") || !strings.Contains(b.String(), "Add a scope") {
		t.Fatal("page not escaped or button missing")
	}
}
