// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
)

func TestSuppress_DropsOnlyTheDisabledAnswerAndItsReverse(t *testing.T) {
	t.Parallel()
	rr := func(owner string, typ uint16, rd []byte, err error) dnsanswer.RR {
		if err != nil {
			t.Fatal(err)
		}
		return dnsanswer.RR{Owner: owner, Type: typ, RData: rd}
	}
	a1, e1 := dnsanswer.RDataA("10.0.0.1")
	a2, e2 := dnsanswer.RDataA("10.0.0.2")
	ptr, e3 := dnsanswer.ToWire("web.demo.lan")
	spec := &dnsanswer.Spec{RRs: []dnsanswer.RR{
		rr("web.demo.lan", dnsanswer.TypeA, a1, e1),
		rr("web.demo.lan", dnsanswer.TypeA, a2, e2),
		rr("1.0.0.10.in-addr.arpa", dnsanswer.TypePTR, ptr, e3),
		rr("2.0.0.10.in-addr.arpa", dnsanswer.TypePTR, ptr, e3),
	}}
	domains := []config.LocalDomain{{Name: "demo.lan", Records: []config.LocalDomainHost{
		{Host: "web", Type: "A", Value: "10.0.0.1", Disabled: true},
		{Host: "web", Type: "A", Value: "10.0.0.2"},
	}}}
	off := Suppress(spec, config.DisabledLocalDomainRecords(domains))
	if !off["web.demo.lan"] {
		t.Errorf("names = %v", off)
	}
	var left []string
	for _, r := range spec.RRs {
		left = append(left, r.Owner)
	}
	if len(left) != 2 || left[0] != "web.demo.lan" || left[1] != "2.0.0.10.in-addr.arpa" {
		t.Errorf("left = %v, want the second address and its reverse only", left)
	}
}

func TestMigrateOps_LeavesDisabledRecordsOutAndSaysSo(t *testing.T) {
	t.Parallel()
	c := &config.Cluster{LocalDomains: []config.LocalDomain{{Name: "demo.lan", Records: []config.LocalDomainHost{
		{Host: "on", Type: "A", Value: "10.0.0.1"},
		{Host: "gone", Type: "A", Value: "10.0.0.2", Disabled: true},
	}}}}
	ops, rep := MigrateOps(c)
	for _, op := range ops {
		if op.Type == TypeHost {
			h, err := DecodeHost(op.Body)
			if err != nil || h.Label == "gone" {
				t.Errorf("host row %+v %v", h, err)
			}
		}
	}
	if len(rep.Skipped) != 1 {
		t.Errorf("skipped = %v, want the disabled record named", rep.Skipped)
	}
	if got := config.ExpandedLocalDomainRecords(c.LocalDomains); len(got) != 1 || got[0].Name != "on.demo.lan." {
		t.Errorf("served records = %+v", got)
	}
}
