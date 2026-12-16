// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseImportFormats(t *testing.T) {
	tests := []struct {
		name, text string
		want       []string
	}{
		{"csv name,type,value", "scanner,A,10.0.16.11", []string{"new A|scanner|10.0.16.11"}},
		{"csv with header name,type,value", "name,type,value\nscanner,A,10.0.16.11", []string{"new A|scanner|10.0.16.11"}},
		{"csv with three useless columns", "a,b,c", []string{"skipped"}},
		{"origin below the domain", "$ORIGIN av.example.lan.\nmixer2 IN A 10.0.17.11", []string{"new A|mixer2.av|10.0.17.11"}},
		{"relative origin, target and continuation", "$ORIGIN av\nfiles IN CNAME mixer\nmx2 IN A 10.0.17.12\n  IN AAAA fd00::12", []string{"new CNAME|files.av|mixer.av", "new A|mx2.av|10.0.17.12", "new AAAA|mx2.av|fd00::12"}},
		{"origin outside the domain", "$ORIGIN other.test.\nx IN A 10.0.0.1", []string{"skipped"}},
		{"origin back to the domain", "$ORIGIN av.example.lan.\n$ORIGIN example.lan.\nnas IN A 10.0.0.1", []string{"new A|nas|10.0.0.1"}},
		{"hosts line with two names", "10.0.19.11  wiki  intranet # web", []string{"new A|wiki|10.0.19.11", "new A|intranet|10.0.19.11"}},
		{"host-record", "host-record=tv.example.lan,10.0.21.11", []string{"new A|tv|10.0.21.11"}},
		{"host-record with two addresses and a ttl", "host-record=tv,10.0.21.11,fd00::21,300", []string{"new A|tv|10.0.21.11|ttl=300", "new AAAA|tv|fd00::21|ttl=300"}},
		{"host-record outside the domain", "host-record=tv.other.test,10.0.21.11", []string{"skipped"}},
		{"host-record without an address", "host-record=tv.example.lan", []string{"skipped"}},
		{"dnsmasq address", "address=/radio.example.lan/10.0.22.11", []string{"new A|radio|10.0.22.11"}},
		{"dnsmasq address for all names", "address=/#/10.0.22.11", []string{"skipped"}},
		{"dnsmasq address that blocks", "address=/ads.example.lan/", []string{"skipped"}},
		{"bad IPv4", "broken IN A 10.0.20.999", []string{"skipped"}},
		{"IPv6 in an A record", "broken IN A fd00::1", []string{"skipped"}},
		{"IPv4 in an AAAA record", "broken IN AAAA 10.0.0.1", []string{"skipped"}},
		{"ttl 1h on the line", "clock 1h IN A 10.0.18.11", []string{"new A|clock|10.0.18.11|ttl=3600"}},
		{"$TTL 1h30m", "$TTL 1h30m\nclock IN A 10.0.18.11", []string{"new A|clock|10.0.18.11|ttl=5400"}},
		{"a host called 1h", "1h IN A 10.0.18.12", []string{"new A|1h|10.0.18.12"}},
		{"SOA over several lines", "@ IN SOA ns admin (\n 2026121601 ; serial\n 3600\n 600\n 86400\n 300 )\ngateway IN A 10.0.23.1", []string{"skipped", "new A|gateway|10.0.23.1"}},
		{"parenthesis never closed", "@ IN SOA ns admin (\ngateway IN A 10.0.23.1", []string{"skipped", "new A|gateway|10.0.23.1"}},
		{"parenthesis inside a TXT", "@ IN TXT \"note (one\"\nnas IN A 10.0.0.5", []string{"new TXT|@|note (one", "new A|nas|10.0.0.5"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, r := range parseImport("example.lan", nil, tt.text) {
				if r.Status == "skipped" {
					got = append(got, "skipped")
				} else {
					got = append(got, r.Status+" "+r.Line)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("got  %q\nwant %q\nrows %+v", got, tt.want, parseImport("example.lan", nil, tt.text))
			}
		})
	}
}

func TestParseImportDnsmasqAddressNote(t *testing.T) {
	rows := parseImport("example.lan", nil, "address=/radio.example.lan/10.0.22.11")
	if len(rows) != 1 || rows[0].Note != dnsmasqAddressNote {
		t.Fatalf("%+v", rows)
	}
}

func TestPlanAllImportReadsTheSameFormats(t *testing.T) {
	plan := planAllImport(nil, "", "10.0.19.11 wiki.example.lan intranet.example.lan\nhost-record=tv.example.lan,10.0.21.11\naddress=/radio.example.lan/10.0.22.11")
	if len(plan.Groups) != 1 || len(plan.Skipped) != 0 {
		t.Fatalf("%+v", plan)
	}
	g := plan.Groups[0]
	if g.Domain != "example.lan" || g.New != 4 || !strings.Contains(strings.Join(g.Notes, " "), "every name below it") {
		t.Fatalf("%+v", g)
	}
}

func TestImportLinesAreBounded(t *testing.T) {
	list := func(item string) string { return strings.Repeat(item, 4000) }
	for name, text := range map[string]string{
		"host-record with many names and addresses": "host-record=" + list("a,") + list("10.0.0.1,"),
		"hosts line with many names":                "10.0.0.1" + strings.Repeat(" h", importMaxLines+100),
	} {
		t.Run(name, func(t *testing.T) {
			if lines, cut := importLines(text); len(lines) != importMaxLines || !cut {
				t.Fatalf("%d lines, cut %v", len(lines), cut)
			}
		})
	}
}

func TestZoneTTLDoesNotOverflow(t *testing.T) {
	if n, ok := zoneTTL(strings.Repeat("2000000000w", 9000)); ok {
		t.Fatalf("accepted as %d", n)
	}
}
