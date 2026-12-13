// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"fmt"
	"slices"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
)

func ptrTargets(spec *dnsanswer.Spec, rev string) []string {
	var out []string
	for _, rr := range spec.RRs {
		if rr.Owner == rev && rr.Type == dnsanswer.TypePTR {
			out = append(out, string(rr.RData))
		}
	}
	return out
}

func wire(t *testing.T, names ...string) []string {
	t.Helper()
	var out []string
	for _, n := range names {
		w, err := dnsanswer.ToWire(n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(w))
	}
	return out
}

func TestReverseListsEveryNameOfAnAddress(t *testing.T) {
	records := []config.DNSRecord{
		{Name: "web.lan.", Type: "A", Value: "10.0.0.5"},
		{Name: "api.lan.", Type: "A", Value: "10.0.0.5"},
		{Name: "www.lan.", Type: "CNAME", Value: "web.lan."},
		{Name: "own.lan.", Type: "A", Value: "10.0.0.6"},
		{Name: "other.lan.", Type: "A", Value: "10.0.0.6"},
		{Name: "6.0.0.10.in-addr.arpa.", Type: "PTR", Value: "chosen.lan."},
	}
	for i := range 200 {
		records = append(records, config.DNSRecord{Name: fmt.Sprintf("ad%d.lan.", i), Type: "A", Value: "10.0.0.7"},
			config.DNSRecord{Name: fmt.Sprintf("bl%d.lan.", i), Type: "A", Value: "0.0.0.0"})
	}
	spec, errs := SpecFromRecords(records, 1, 5)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if got := ptrTargets(spec, "5.0.0.10.in-addr.arpa"); !slices.Equal(got, wire(t, "web.lan", "api.lan")) {
		t.Errorf("both names, no alias: %q", got)
	}
	if got := ptrTargets(spec, "6.0.0.10.in-addr.arpa"); !slices.Equal(got, wire(t, "chosen.lan")) {
		t.Errorf("the authored PTR replaces the generated ones: %q", got)
	}
	if n := len(ptrTargets(spec, "7.0.0.10.in-addr.arpa")); n != maxPTRNames {
		t.Errorf("%d names on one address", n)
	}
	if n := len(ptrTargets(spec, "0.0.0.0.in-addr.arpa")); n != 1 {
		t.Errorf("%d names on 0.0.0.0", n)
	}
	if _, err := spec.Build(); err != nil {
		t.Fatal(err)
	}
}
