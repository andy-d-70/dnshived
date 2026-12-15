package main

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

func batchTestCluster() config.Cluster {
	return config.Cluster{
		Platform: &config.Platform{},
		Scopes: map[string]config.ScopeConfig{
			"src": {Parent: "ens19", VLANID: 1250, VIP: "172.17.0.1/24", VRRPID: 10, PreferredWorker: "core-1",
				DHCPRange: [2]string{"172.17.0.100", "172.17.0.150"}, Gateway: "172.17.0.254",
				Reservations: []config.Reservation{{MAC: "02:00:5e:00:00:01", IP: "172.17.0.200", Hostname: "printer"}}},
		},
	}
}

func hasFinding(r batchRow, sub string) bool {
	for _, l := range append(append([]string{}, r.Errors...), r.Warnings...) {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func TestBatchCopyAScope(t *testing.T) {
	c := batchTestCluster()
	in := batchInput{Mode: "copy", Source: "src", NamePattern: "dante_12xy", NameStart: 1200, VLANFirst: 2250, VLANLast: 2500, VLANStep: 10,
		SubnetFirst: "172.16.25.0/24", SubnetLast: "172.16.50.0/24", WithRes: true}
	rows, err := batchBuild(c, in)
	if err != nil || len(rows) != 26 {
		t.Fatalf("%d %v", len(rows), err)
	}
	first, last := rows[0], rows[25]
	if first.Name != "dante_1200" || first.New.VLANID != 2250 || first.New.VIP != "172.16.25.1/24" || first.New.Gateway != "172.16.25.254" ||
		first.New.DHCPRange[0] != "172.16.25.100" || first.New.Reservations[0].IP != "172.16.25.200" {
		t.Fatalf("%+v", first)
	}
	if last.Name != "dante_1225" || last.New.VLANID != 2500 || last.New.VIP != "172.16.50.1/24" {
		t.Fatalf("%+v", last)
	}
	ids := map[int]string{}
	for _, r := range rows {
		if len(r.Errors) != 0 {
			t.Fatalf("%s: %v", r.Name, r.Errors)
		}
		if r.New.VRRPID == 0 {
			t.Fatalf("%s has no VRRP id", r.Name)
		}
		if prev, dup := ids[r.New.VLANID*1000+r.New.VRRPID]; dup {
			t.Fatalf("VRRP id repeated on one VLAN: %s %s", prev, r.Name)
		}
		ids[r.New.VLANID*1000+r.New.VRRPID] = r.Name
	}
	if c.Scopes["src"].VIP != "172.17.0.1/24" || len(c.Scopes) != 1 {
		t.Fatal("the cluster was changed")
	}
}

func TestBatchCountMismatchAndCollisions(t *testing.T) {
	c := batchTestCluster()
	in := batchInput{Mode: "copy", Source: "src", NamePattern: "d_xx", NameStart: 1, VLANFirst: 2250, VLANLast: 2500, VLANStep: 1,
		SubnetFirst: "172.16.25.0/24", SubnetLast: "172.16.50.0/24"}
	if _, err := batchBuild(c, in); err == nil || !strings.Contains(err.Error(), "same number") {
		t.Fatalf("251 VLANs against 26 subnets: %v", err)
	}
	in.VLANLast, in.VLANStep = 1250, 1
	in.VLANFirst = 1250
	in.SubnetFirst, in.SubnetLast = "172.17.0.0/24", "172.17.0.0/24"
	in.NamePattern, in.NameStart = "src", 1
	if _, err := batchBuild(c, in); err == nil {
		t.Fatal("a pattern without a counter was accepted")
	}
	in.NamePattern = "sx"
	rows, err := batchBuild(c, in)
	if err != nil {
		t.Fatal(err)
	}
	r := rows[0]
	if !hasFinding(r, "VLAN 1250 is already used") || !hasFinding(r, "overlaps scope src") {
		t.Fatalf("collisions not found: %v", r.Errors)
	}
	in.NamePattern = "srcx"
	in.NameStart = 0
	c.Scopes["src0"] = config.ScopeConfig{Parent: "ens20", VLANID: 7, VIP: "10.9.9.1/24"}
	rows, err = batchBuild(c, in)
	if err != nil || !hasFinding(rows[0], "a scope with this name exists") {
		t.Fatalf("name collision: %v %v", rows[0].Errors, err)
	}
}

func TestBatchAddUsesDefaultsAndSets(t *testing.T) {
	c := batchTestCluster()
	c.DefaultDHCPOptions = []string{"dhcp-option=15,office.lan"}
	in := batchInput{Mode: "add", NamePattern: "vlan_xxx", NameStart: 301, VLANFirst: 301, VLANLast: 303, VLANStep: 1,
		SubnetFirst: "10.30.1.0/24", SubnetLast: "10.30.3.0/24", Parent: "ens19", ClientDNS: "10.30.0.2", DHCPBody: "dhcp-option=3,10.30.1.254\ndhcp-option=6,1.1.1.1"}
	rows, err := batchBuild(c, in)
	if err != nil || len(rows) != 3 {
		t.Fatalf("%d %v", len(rows), err)
	}
	r := rows[2]
	if r.Name != "vlan_303" || r.New.VIP != "10.30.3.1/24" || r.New.Gateway != "10.30.3.1" || r.New.DHCPRange != [2]string{"10.30.3.100", "10.30.3.200"} ||
		r.New.ClientDNSServer != "10.30.0.2" || len(r.New.DHCPOptions) != 2 || r.New.Parent != "ens19" {
		t.Fatalf("%+v", r.New)
	}
	if batchDigest(rows) == "" || batchDigest(rows) != batchDigest(rows) {
		t.Fatal("digest")
	}
}

func TestBatchEditMovesVLANsAndNetworksTogether(t *testing.T) {
	c := batchTestCluster()
	for i, v := range []int{3001, 3002, 3003} {
		n := "s" + string(rune('a'+i))
		c.Scopes[n] = config.ScopeConfig{Parent: "ens19", VLANID: v, VRRPID: 20 + i, VIP: "172.17." + string(rune('1'+i)) + ".1/24", Gateway: "172.17." + string(rune('1'+i)) + ".254",
			DHCPRange:    [2]string{"172.17." + string(rune('1'+i)) + ".100", "172.17." + string(rune('1'+i)) + ".150"},
			Reservations: []config.Reservation{{MAC: "02:00:5e:00:00:1" + string(rune('0'+i)), IP: "172.17." + string(rune('1'+i)) + ".200"}}}
	}
	in := batchInput{Mode: "edit", SelFrom: 3001, SelTo: 3003, ChangeVLAN: true, VLANFirst: 2001, VLANLast: 2003, VLANStep: 1,
		ChangeSubnet: true, SubnetFirst: "10.20.30.0/24", SubnetLast: "10.20.32.0/24", WithRes: true}
	rows, err := batchBuild(c, in)
	if err != nil || len(rows) != 3 {
		t.Fatalf("%d %v", len(rows), err)
	}
	if rows[0].Name != "sa" || rows[0].New.VLANID != 2001 || rows[0].New.VIP != "10.20.30.1/24" || rows[0].New.Reservations[0].IP != "10.20.30.200" {
		t.Fatalf("%+v", rows[0].New)
	}
	for _, r := range rows {
		if len(r.Errors) != 0 {
			t.Fatalf("%s %v", r.Name, r.Errors)
		}
		if len(r.Notes) == 0 || !strings.Contains(strings.Join(r.Notes, " "), "leases end") {
			t.Fatalf("the lease warning is missing: %v", r.Notes)
		}
	}
	in.WithRes = false
	rows, _ = batchBuild(c, in)
	if rows[0].New.Reservations[0].IP != "172.17.1.200" || !hasFinding(rows[0], "outside the scope's network") {
		t.Fatalf("reservations left behind must be flagged: %v %v", rows[0].New.Reservations, rows[0].Errors)
	}
	in.SubnetLast = "10.20.31.0/24"
	if _, err := batchBuild(c, in); err == nil {
		t.Fatal("3 scopes against 2 networks accepted")
	}
	in.SubnetLast, in.WithRes = "10.20.32.0/24", true
	c.Scopes["pool"] = config.ScopeConfig{Parent: "ens19", VLANID: 2002, VIP: "10.99.9.1/24"}
	rows, _ = batchBuild(c, in)
	if !hasFinding(rows[1], "VLAN 2002 is already used by scope pool") {
		t.Fatalf("%v", rows[1].Errors)
	}
}

func TestBatchPageRenders(t *testing.T) {
	var b strings.Builder
	rows := []batchRow{{Name: "<x>", New: config.ScopeConfig{VLANID: 5, VIP: "10.1.1.1/24"}, Errors: []string{"<bad>"}}}
	d := batchPageData{Mode: "copy", In: batchInput{Mode: "copy"}, Rows: rows, ShowResults: true, Bad: 1, Good: 0}
	if err := batchPageTmpl.ExecuteTemplate(&b, "scopes-batch", d); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<x>") || strings.Contains(b.String(), "<bad>") {
		t.Fatal("not escaped")
	}
}
