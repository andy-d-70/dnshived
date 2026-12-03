// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import "testing"

func TestSuppressedDNSRecords_SparesAnEnabledTwin(t *testing.T) {
	t.Parallel()
	rec := func(host, value string, off bool) LocalDomainHost {
		return LocalDomainHost{Host: host, Type: "A", Value: value, Disabled: off}
	}
	c := &Cluster{
		GlobalDNSRecords: []DNSRecord{{Name: "WEB.demo.lan.", Type: "a", Value: "10.0.0.1", TTL: 60}},
		Scopes:           map[string]ScopeConfig{"o": {DNSRecords: []DNSRecord{{Name: "nas.demo.lan", Type: "A", Value: "10.0.0.2"}}}},
		LocalDomains: []LocalDomain{{Name: "demo.lan", Records: []LocalDomainHost{
			rec("web", "10.0.0.1", true), rec("nas", "10.0.0.2", true), rec("gone", "10.0.0.3", true),
			rec("web", "10.0.0.9", true), rec("on", "10.0.0.4", false),
		}}},
	}
	got := c.SuppressedDNSRecords()
	if len(got) != 2 || got[0].Name != "gone.demo.lan." || got[1].Value != "10.0.0.9" {
		t.Errorf("suppressed = %+v, want gone and web's other address", got)
	}
}
