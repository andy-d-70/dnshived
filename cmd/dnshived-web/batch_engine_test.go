package main

import (
	"net/netip"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestBatchExpandPattern(t *testing.T) {
	cases := []struct {
		pat        string
		start, i   int
		want, fail string
	}{
		{"dante_12xy", 1200, 0, "dante_1200", ""},
		{"dante_12xy", 1200, 90, "dante_1290", ""},
		{"1xy", 123, 5, "128", ""},
		{"v-xx-a", 7, 3, "v-10-a", ""},
		{"dante_12xy", 1200, 100, "", "outgrows"},
		{"nocounter", 1, 0, "", "no x"},
		{"yellow_xy", 5, 1, "yellow_06", ""},
	}
	for _, c := range cases {
		got, err := batchExpandPattern(c.pat, c.start, c.i)
		if c.fail != "" {
			if err == nil || !strings.Contains(err.Error(), c.fail) {
				t.Errorf("%s: err %v", c.pat, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v want %q", c.pat, got, err, c.want)
		}
	}
}

func TestBatchRanges(t *testing.T) {
	v, err := batchVLANRange(2250, 2500, 10)
	if err != nil || len(v) != 26 || v[25] != 2500 {
		t.Fatalf("%v %v", len(v), err)
	}
	s, err := batchSubnetRange(netip.MustParsePrefix("172.16.25.0/24"), netip.MustParsePrefix("172.16.50.0/24"))
	if err != nil || len(s) != 26 || s[25].String() != "172.16.50.0/24" {
		t.Fatalf("%v %v", len(s), err)
	}
	if _, err := batchSubnetRange(netip.MustParsePrefix("172.16.25.0/24"), netip.MustParsePrefix("172.16.50.0/23")); err == nil {
		t.Fatal("different sizes accepted")
	}
	if _, err := batchSubnetRange(netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("10.0.0.0/16")); err != nil {
		t.Fatal("a single network is a range of one")
	}
	if _, err := batchSubnetRange(netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("10.200.0.0/24")); err == nil {
		t.Fatal("a huge range must be refused")
	}
	if _, err := batchVLANRange(1, 4094, 1); err == nil {
		t.Fatal("too many VLANs accepted")
	}
	if _, err := batchVLANRange(300, 200, 1); err == nil {
		t.Fatal("reversed range accepted")
	}
}

func TestBatchMoveScopeFollowsEveryDependency(t *testing.T) {
	src := config.ScopeConfig{
		Parent: "ens19", VLANID: 1250, VIP: "172.17.0.1/24", NodeIP: "172.17.0.22/24",
		NodeIPOverrides: map[string]string{"core-2": "172.17.0.23/24"},
		DHCPRange:       [2]string{"172.17.0.100", "172.17.0.150"}, Gateway: "172.17.0.254",
		ClientDNSServer: "172.17.0.1,9.9.9.9",
		DHCPOptions:     []string{"dhcp-option=121,172.17.0.0/24,172.17.0.254", "dhcp-option=42,172.17.0.5"},
		DNSRecords:      []config.DNSRecord{{Name: "a.lan.", Type: "A", Value: "172.17.0.7"}, {Name: "b.lan.", Type: "A", Value: "8.8.8.8"}},
		Reservations:    []config.Reservation{{MAC: "aa:bb:cc:00:00:01", IP: "172.17.0.200"}},
		Shelved:         []config.Reservation{{MAC: "aa:bb:cc:00:00:09", IP: "172.17.0.201"}},
	}
	from, to := netip.MustParsePrefix("172.17.0.0/24"), netip.MustParsePrefix("10.20.30.0/24")
	sc, notes := batchMoveScope(src, from, to, true)
	if sc.VIP != "10.20.30.1/24" || sc.NodeIP != "10.20.30.22/24" || sc.NodeIPOverrides["core-2"] != "10.20.30.23/24" ||
		sc.DHCPRange != [2]string{"10.20.30.100", "10.20.30.150"} || sc.Gateway != "10.20.30.254" || sc.ClientDNSServer != "10.20.30.1,9.9.9.9" {
		t.Fatalf("%+v", sc)
	}
	if sc.DHCPOptions[0] != "dhcp-option=121,10.20.30.0/24,10.20.30.254" || sc.DHCPOptions[1] != "dhcp-option=42,10.20.30.5" {
		t.Fatalf("%v", sc.DHCPOptions)
	}
	if sc.DNSRecords[0].Value != "10.20.30.7" || sc.DNSRecords[1].Value != "8.8.8.8" {
		t.Fatalf("%v", sc.DNSRecords)
	}
	if len(sc.Reservations) != 1 || sc.Reservations[0].IP != "10.20.30.200" || len(sc.Shelved) != 0 || len(notes) != 0 {
		t.Fatalf("%+v %v", sc.Reservations, notes)
	}
	if src.VIP != "172.17.0.1/24" || src.Reservations[0].IP != "172.17.0.200" {
		t.Fatal("the source was changed")
	}
	if noRes, _ := batchMoveScope(src, from, to, false); len(noRes.Reservations) != 0 {
		t.Fatal("reservations copied without the tick")
	}
	if got := batchReservationClashes(sc); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	sc.Reservations = append(sc.Reservations, config.Reservation{MAC: "aa:bb:cc:00:00:02", IP: "10.20.30.120"}, config.Reservation{MAC: "aa:bb:cc:00:00:03", IP: "10.20.30.1"})
	if got := batchReservationClashes(sc); len(got) != 2 {
		t.Fatalf("pool and VIP clashes: %v", got)
	}
	small, notes := batchMoveScope(src, from, netip.MustParsePrefix("10.20.30.0/26"), true)
	if small.Reservations[0].IP != "172.17.0.200" || len(notes) == 0 {
		t.Fatalf("an address that does not fit must stay and be reported: %+v %v", small.Reservations, notes)
	}
}
