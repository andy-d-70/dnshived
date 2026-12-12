// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestDomainHostLine_DisabledRoundTrips(t *testing.T) {
	t.Parallel()
	for _, h := range []config.LocalDomainHost{
		{Host: "a", Type: "A", Value: "10.0.0.1", Disabled: true},
		{Host: "a", Type: "A", Value: "10.0.0.1", TTL: 60, ProbeDisabled: true, Disabled: true},
		{Host: "t", Type: "TXT", Value: "off"},
		{Host: "t", Type: "TXT", Value: "off", Disabled: true},
		{Host: "c", Type: "CAA", CAATag: "issue", Value: "off"},
		{Host: "m", Type: "MX", Target: "mail.lan.", Priority: 10, Disabled: true},
		{Host: "s", Type: "SRV", Target: "h.lan.", Port: 1, Priority: 2, Weight: 3, Disabled: true},
	} {
		line := formatDomainHostLine(h)
		got, err := parseDomainHostLine(line)
		if err != nil || got != h {
			t.Errorf("%q -> %+v, %v; want %+v", line, got, err, h)
		}
	}
}

func TestApplyBulk_DisableAndEnable(t *testing.T) {
	t.Parallel()
	in := []config.LocalDomain{{Name: "demo.lan", Records: []config.LocalDomainHost{
		{Host: "a", Type: "A", Value: "10.0.0.1"}, {Host: "b", Type: "A", Value: "10.0.0.2"},
	}}}
	sel := map[string]bool{formatDomainHostLine(in[0].Records[0]): true}
	out, changes, err := applyBulk(in, 0, sel, bulkSpec{Action: "disable"})
	if err != nil || len(changes) != 1 || !out[0].Records[0].Disabled || out[0].Records[1].Disabled || in[0].Records[0].Disabled {
		t.Fatalf("disable: %+v %v %v (input must stay unchanged)", out, changes, err)
	}
	if err := precheckRecord(out[0].Records, in[0].Records[0], -1); err == nil {
		t.Error("an enabled twin of a disabled record must be a duplicate")
	}
	zone := domainZoneText(out[0])
	if !strings.Contains(zone, "; disabled: a IN A 10.0.0.1") {
		t.Errorf("zone export must comment the disabled record out:\n%s", zone)
	}
	back, _, err := applyBulk(out, 0, map[string]bool{formatDomainHostLine(out[0].Records[0]): true}, bulkSpec{Action: "enable"})
	if err != nil || back[0].Records[0].Disabled {
		t.Fatalf("enable: %+v %v", back, err)
	}
}
