// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func copySource() config.Cluster {
	return config.Cluster{Scopes: map[string]config.ScopeConfig{"av": {
		Parent: "eth0", VLANID: 42, VIP: "10.0.42.1/24", NodeIP: "10.0.42.22/24", Gateway: "10.0.42.254",
		DHCPRange: [2]string{"10.0.42.100", "10.0.42.200"}, VRRPID: 42, PreferredWorker: "core-2",
		DHCPOptions:     []string{"42,192.0.2.1"},
		NodeIPOverrides: map[string]string{"core-2": "10.0.42.7/24"},
		Reservations:    []config.Reservation{{MAC: "00:00:00:00:00:0a", IP: "10.0.42.11", Hostname: "mixer", ID: "r-1", Names: []string{"desk"}}},
		Shelved:         []config.Reservation{{MAC: "00:00:00:00:00:0b", IP: "10.0.42.12"}},
		DNSRecords:      []config.DNSRecord{{Name: "nas", Type: "A", Value: "10.0.42.5"}},
		ContentLinks:    map[string]config.ContentLink{"dns_records": {}, "dhcp_options": {}, "reservations": {}},
		ParkedNote:      &config.ParkedNote{}, RebalanceApprovedAt: 5,
	}}}
}

func TestScopeCopy_PrefillAndBuild(t *testing.T) {
	c := copySource()
	f := newScopeCopyForm(c, "av")
	if f.VLANID != "43" || f.VRRPID == "" || f.VRRPID == "42" || f.Subnet != "10.0.42.0/24" || f.ReservationCount != 1 || f.Reservations {
		t.Fatalf("prefill %+v", f)
	}
	f.Name, f.VIP, f.Reservations = "av2", "10.0.43.1/24", true
	sc, errs := buildScopeCopy(c, f)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	r := sc.Reservations[0]
	if sc.VLANID != 43 || r.IP != "10.0.43.11" || r.ID == "r-1" || r.ID == "" || r.Hostname != "mixer" {
		t.Fatalf("copy %+v %+v", sc, r)
	}
	if sc.Shelved != nil || sc.DNSRecords != nil || sc.ParkedNote != nil || sc.RebalanceApprovedAt != 0 || len(sc.ContentLinks) != 2 {
		t.Fatalf("source-only data was copied: %+v", sc)
	}
	if sc.NodeIP != "" || sc.NodeIPOverrides["core-2"] != "10.0.43.7/24" {
		t.Fatalf("node addresses: %q %v", sc.NodeIP, sc.NodeIPOverrides)
	}
	sc.DHCPOptions[0], sc.Reservations[0].Names[0] = "changed", "changed"
	if src := c.Scopes["av"]; src.DHCPOptions[0] != "42,192.0.2.1" || src.Reservations[0].Names[0] != "desk" || src.Reservations[0].IP != "10.0.42.11" || len(src.ContentLinks) != 3 {
		t.Fatalf("the source changed: %+v", src)
	}
	f.Reservations = false
	if sc, _ := buildScopeCopy(c, f); sc.Reservations != nil || len(sc.ContentLinks) != 1 {
		t.Fatalf("without reservations: %+v", sc)
	}
}

func TestScopeCopy_Refusals(t *testing.T) {
	c := copySource()
	c.ParkedScopes = map[string]config.ScopeConfig{"old": {}}
	for name, tc := range map[string]struct {
		edit func(f *scopeCopyForm)
		want string
	}{
		"same name":   {func(f *scopeCopyForm) { f.Name = "av" }, "already exists"},
		"parked name": {func(f *scopeCopyForm) { f.Name = "old" }, "parked"},
		"no name":     {func(f *scopeCopyForm) { f.Name = "" }, "needs a name"},
		"bad vlan":    {func(f *scopeCopyForm) { f.VLANID = "x" }, "VLAN id"},
		"bad lease":   {func(f *scopeCopyForm) { f.LeaseTime = "soon" }, "lease time"},
		"too small":   {func(f *scopeCopyForm) { f.Reservations, f.VIP = true, "10.0.43.1/29" }, "does not fit"},
		"source gone": {func(f *scopeCopyForm) { f.Source = "nope" }, "not in the configuration"},
	} {
		f := newScopeCopyForm(c, "av")
		f.Name = "av2"
		tc.edit(&f)
		if _, errs := buildScopeCopy(c, f); !strings.Contains(strings.Join(errs, "\n"), tc.want) {
			t.Errorf("%s: %v, want %q", name, errs, tc.want)
		}
	}
}

func TestMoveAddr(t *testing.T) {
	from, to := netip.MustParsePrefix("10.0.0.0/23"), netip.MustParsePrefix("192.0.2.0/24")
	for _, tc := range []struct {
		in, want string
	}{{"10.0.0.9", "192.0.2.9"}, {"10.0.1.9", ""}, {"10.0.0.0", ""}, {"10.0.0.255", ""}, {"10.9.0.1", ""}} {
		got, ok := moveAddr(netip.MustParseAddr(tc.in), from, to)
		if ok != (tc.want != "") || ok && got.String() != tc.want {
			t.Errorf("%s: %v %v, want %q", tc.in, got, ok, tc.want)
		}
	}
}

func TestScopeCopy_FormEscapes(t *testing.T) {
	c := copySource()
	f := newScopeCopyForm(c, "av")
	f.Name, f.Errors = `"><script>x</script>`, []string{"<b>"}
	var b bytes.Buffer
	if err := scopeCopyPageTmpl.Execute(&b, f); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); strings.Contains(out, "<script>x") || strings.Contains(out, "<b>") || !strings.Contains(out, `action="/scopes/av/copy"`) {
		t.Fatal("the form is not escaped or posts to the wrong place")
	}
}
