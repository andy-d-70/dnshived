// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import (
	"slices"
	"testing"
)

func conflictKeys(c *Cluster) []string {
	var keys []string
	for _, x := range c.DataConflicts() {
		keys = append(keys, x.Key)
	}
	return keys
}

func TestDataConflicts_DNS(t *testing.T) {
	t.Parallel()
	cn := func(name, target string) DNSRecord { return DNSRecord{Name: name, Type: "CNAME", Value: target} }
	a := func(name string) DNSRecord { return DNSRecord{Name: name, Type: "A", Value: "10.0.0.1"} }
	domain := func(rs ...LocalDomainHost) []LocalDomain { return []LocalDomain{{Name: "demo.lan", Records: rs}} }
	for name, tc := range map[string]struct {
		c    Cluster
		want []string
	}{
		"two CNAMEs":                    {Cluster{GlobalDNSRecords: []DNSRecord{cn("two.lan", "a.lan"), cn("two.lan", "b.lan")}}, []string{"dns two.lan"}},
		"same CNAME twice":              {Cluster{GlobalDNSRecords: []DNSRecord{cn("two.lan", "a.lan"), cn("TWO.lan.", "a.lan")}}, []string{"dns two.lan"}},
		"global beside domain":          {Cluster{GlobalDNSRecords: []DNSRecord{cn("x.demo.lan", "b.lan")}, LocalDomains: domain(LocalDomainHost{Host: "x", Type: "CNAME", Value: "a.lan."})}, []string{"dns x.demo.lan"}},
		"CNAME beside A, other case":    {Cluster{LocalDomains: domain(LocalDomainHost{Host: "shop", Type: "CNAME", Value: "web.lan."}, LocalDomainHost{Host: "SHOP", Type: "A", Value: "10.0.0.1"})}, []string{"dns shop.demo.lan"}},
		"disabled record still counts":  {Cluster{LocalDomains: domain(LocalDomainHost{Host: "shop", Type: "CNAME", Value: "web.lan."}, LocalDomainHost{Host: "shop", Type: "A", Value: "10.0.0.1", Disabled: true})}, []string{"dns shop.demo.lan"}},
		"CNAME beside reservation name": {Cluster{GlobalDNSRecords: []DNSRecord{cn("nas", "a.lan")}, Scopes: map[string]ScopeConfig{"o": {Reservations: []Reservation{{MAC: "02:00:00:00:00:01", IP: "10.0.0.5", Names: []string{"nas"}}}}}}, []string{"dns nas"}},
		"loop":                          {Cluster{GlobalDNSRecords: []DNSRecord{cn("a.lan", "b.lan"), cn("b.lan", "a.lan")}}, []string{"dns loop a.lan"}},
		"self loop":                     {Cluster{GlobalDNSRecords: []DNSRecord{cn("a.lan", "A.lan.")}}, []string{"dns loop a.lan"}},
		"two addresses are fine":        {Cluster{GlobalDNSRecords: []DNSRecord{a("web.lan"), a("web.lan")}}, nil},
		"chain is fine":                 {Cluster{GlobalDNSRecords: []DNSRecord{cn("a.lan", "b.lan"), cn("b.lan", "c.lan"), a("c.lan")}}, nil},
	} {
		if got := conflictKeys(&tc.c); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestDataConflicts_Reservations(t *testing.T) {
	t.Parallel()
	res := func(ip string, n int) Reservation {
		return Reservation{MAC: "02:00:00:00:00:0" + string(rune('0'+n)), IP: ip}
	}
	scope := func(rs ...Reservation) Cluster {
		return Cluster{Scopes: map[string]ScopeConfig{"o": {VIP: "10.0.0.1/24", Reservations: rs}}}
	}
	for name, tc := range map[string]struct {
		c    Cluster
		want []string
	}{
		"fine":      {scope(res("10.0.0.5", 1), res("10.0.0.6", 2)), nil},
		"twice":     {scope(res("10.0.0.5", 1), res("10.0.0.5", 2)), []string{"reserved o 10.0.0.5"}},
		"outside":   {scope(res("10.9.9.9", 1)), []string{"address o 10.9.9.9"}},
		"network":   {scope(res("10.0.0.0", 1)), []string{"address o 10.0.0.0"}},
		"broadcast": {scope(res("10.0.0.255", 1)), []string{"address o 10.0.0.255"}},
		"on VIP":    {scope(res("10.0.0.1", 1)), []string{"address o 10.0.0.1"}},
	} {
		if got := conflictKeys(&tc.c); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestNewConflicts_OnlyWhatTheChangeAdds(t *testing.T) {
	t.Parallel()
	cn := func(target string) DNSRecord { return DNSRecord{Name: "two.lan", Type: "CNAME", Value: target} }
	with := func(rs ...DNSRecord) *Cluster { return &Cluster{GlobalDNSRecords: rs} }
	old := with(cn("a"), cn("b"))
	if got := NewConflicts(old, old); len(got) != 0 {
		t.Errorf("an existing conflict must not block unrelated changes: %v", got)
	}
	if got := NewConflicts(old, with(cn("a"))); len(got) != 0 {
		t.Errorf("a repair must pass: %v", got)
	}
	three := with(cn("a"), cn("b"), cn("c"))
	if got := NewConflicts(three, old); len(got) != 0 {
		t.Errorf("a partial repair must pass: %v", got)
	}
	if got := NewConflicts(old, three); len(got) != 1 {
		t.Errorf("making it worse must be refused: %v", got)
	}
	if got := NewConflicts(with(cn("a")), old); len(got) != 1 {
		t.Errorf("a new conflict must be refused: %v", got)
	}
	if got := NewConflicts(nil, old); len(got) != 1 {
		t.Errorf("no live configuration: %v", got)
	}
}
