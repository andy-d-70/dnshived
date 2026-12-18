// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"dnshived/internal/addrprobe"
	"dnshived/internal/config"
)

func clientCluster() config.Cluster {
	return config.Cluster{
		ScopeDefaults: &config.ScopeDefaults{NodeIPSuffixes: map[string]string{"core-1": "2"}},
		Scopes: map[string]config.ScopeConfig{"av": {Parent: "eth0", VLANID: 42, VIP: "10.0.42.1/24", Gateway: "10.0.42.254",
			DHCPRange: [2]string{"10.0.42.100", "10.0.42.200"}, DHCPLeaseTime: "1h",
			Reservations: []config.Reservation{{MAC: "00:00:00:00:00:0a", IP: "10.0.42.11"}}}},
	}
}

func TestDescribeClients_WhatCanBeDoneWithEach(t *testing.T) {
	h := func(ip, mac, name string) addrprobe.Host { return addrprobe.Host{IP: ip, MAC: mac, Name: name} }
	got := describeClients(clientCluster(), "av", netip.MustParsePrefix("10.0.42.0/24"), []addrprobe.Host{
		h("10.0.42.150", "00:00:00:00:00:01", "Desk Mixer.local"), h("10.0.42.20", "00:00:00:00:00:02", ""),
		h("10.0.42.1", "00:00:00:00:00:03", ""), h("10.0.42.254", "00:00:00:00:00:04", ""), h("10.0.42.2", "00:00:00:00:00:05", ""),
		h("10.0.42.11", "00:00:00:00:00:0A", ""),
	})
	want := []struct {
		pool, reserve bool
		note          string
	}{{true, true, ""}, {false, true, "outside the pool"}, {false, false, "our virtual address"}, {false, false, "the gateway"},
		{false, false, "a core's address"}, {false, false, "reserved already"}}
	for i, w := range want {
		if got[i].CanPool != w.pool || got[i].CanReserve != w.reserve || got[i].Note != w.note || got[i].Choice != choiceSkip {
			t.Errorf("%s: %+v, want %+v", got[i].IP, got[i], w)
		}
	}
	if got[0].Name != "Desk-Mixer" {
		t.Errorf("name %q", got[0].Name)
	}
}

func TestPlanClients(t *testing.T) {
	c := clientCluster()
	sc := c.Scopes["av"]
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	pick := func(ip, mac, choice string) vlanClient {
		return vlanClient{IP: ip, MAC: mac, Name: "x y", Choice: choice}
	}
	next, leases, errs := planClients(c, "av", sc, []vlanClient{
		pick("10.0.42.150", "00:00:00:00:00:01", choicePool), pick("10.0.42.20", "00:00:00:00:00:02", choiceReserve),
		pick("10.0.42.21", "00:00:00:00:00:03", choiceSkip),
	}, now)
	if len(errs) != 0 || len(leases) != 1 || len(next.Reservations) != 2 || len(sc.Reservations) != 1 {
		t.Fatalf("%v %+v %+v", errs, leases, next.Reservations)
	}
	if l := leases[0]; l.Scope != "av" || l.IP != "10.0.42.150" || l.LeaseSecs != 3600 || l.ExpiresAt != now.Add(time.Hour).Unix() || l.Hostname != "x-y" {
		t.Fatalf("lease %+v", l)
	}
	if r := next.Reservations[1]; r.IP != "10.0.42.20" || r.ID == "" || r.Hostname != "x-y" {
		t.Fatalf("reservation %+v", r)
	}
	for name, picks := range map[string][]vlanClient{
		"pool outside the range": {pick("10.0.42.20", "00:00:00:00:00:02", choicePool)},
		"our address":            {pick("10.0.42.1", "00:00:00:00:00:02", choiceReserve)},
		"other subnet":           {pick("10.0.43.5", "00:00:00:00:00:02", choiceReserve)},
		"reserved address":       {pick("10.0.42.11", "00:00:00:00:00:02", choiceReserve)},
		"reserved device":        {pick("10.0.42.150", "00:00:00:00:00:0a", choicePool)},
		"one address twice":      {pick("10.0.42.150", "00:00:00:00:00:01", choicePool), pick("10.0.42.150", "00:00:00:00:00:02", choicePool)},
		"one device twice":       {pick("10.0.42.150", "00:00:00:00:00:01", choicePool), pick("10.0.42.151", "00:00:00:00:00:01", choicePool)},
		"bad MAC":                {pick("10.0.42.150", "x", choicePool)},
	} {
		if _, _, errs := planClients(c, "av", sc, picks, now); len(errs) == 0 {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestVLANClientsPage_EscapesAndKeepsChoices(t *testing.T) {
	row, err := vlanClient{IP: "10.0.42.150", MAC: "00:00:00:00:00:01", Vendor: "<b>v</b>", CanReserve: true}.Row()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"rows": {"1"}, "row_0": {row}, "name_0": {`"><script>x</script>`}, "act_0": {"reserve"}}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if picks := picksFromForm(r); len(picks) != 1 || picks[0].Name != "scriptxscript" {
		t.Fatalf("picks %+v", picks)
	}
	var b bytes.Buffer
	if err := vlanClientsTmpl.Execute(&b, vlanClientsPage{VLAN: 42, Scope: "av", Searched: true, Clients: keepChoices(r)}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "<script>x") || strings.Contains(out, "<b>v") || !strings.Contains(out, `value="reserve" checked`) {
		t.Fatalf("not escaped, or the choice was lost")
	}
}

func TestScopeOnVLAN(t *testing.T) {
	c := clientCluster()
	if scopeOnVLAN(c, "eth0", 42) != "av" || scopeOnVLAN(c, "ens19", 42) != "av" || scopeOnVLAN(c, "eth0", 43) != "" {
		t.Fatal("wrong scope")
	}
	c.Scopes["av2"] = config.ScopeConfig{Parent: "eth1", VLANID: 42}
	if scopeOnVLAN(c, "ens19", 42) != "" {
		t.Fatal("two scopes on the VLAN: none may be guessed")
	}
}
