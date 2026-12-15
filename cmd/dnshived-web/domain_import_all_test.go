package main

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestAllImportPicksOrCreatesTheDomain(t *testing.T) {
	domains := []config.LocalDomain{
		{Name: "lab.lan", Records: []config.LocalDomainHost{{Host: "old", Type: "A", Value: "10.20.30.1"}}},
		{Name: "linked.lan", ForkedFrom: "lab.lan"},
	}
	text := strings.Join([]string{
		"name,ttl,type,data",
		"web.lab.lan 10.20.30.5",
		"10.20.30.6 db.lab.lan",
		"old.lab.lan 10.20.30.1",
		"a.new.example 10.20.31.1",
		"b.new.example,300,A,10.20.31.2",
		"x.linked.lan 10.20.30.9",
		"bare 10.20.30.7",
		"$TTL 300",
	}, "\n")
	plan := planAllImport(domains, "", text)
	by := map[string]*allImportGroup{}
	for _, g := range plan.Groups {
		by[g.Domain] = g
	}
	if g := by["lab.lan"]; g == nil || g.NewDomain || g.New != 2 {
		t.Fatalf("lab.lan: %+v", g)
	}
	if g := by["new.example"]; g == nil || !g.NewDomain || g.New != 2 {
		t.Fatalf("new.example must be created with both records: %+v", g)
	}
	if g := by["linked.lan"]; g == nil || g.New != 0 {
		t.Fatalf("a linked domain takes nothing: %+v", g)
	}
	if len(plan.Skipped) != 2 {
		t.Fatalf("the bare name and the $ line are skipped: %+v", plan.Skipped)
	}
	with := planAllImport(domains, "lab.lan", "bare 10.20.30.7")
	if len(with.Groups) != 1 || with.Groups[0].Domain != "lab.lan" || with.Groups[0].New != 1 {
		t.Fatalf("%+v", with)
	}
	if d, h, ok := allImportDomain(nil, "nas.lan", ""); !ok || d != "nas.lan" || h != "@" {
		t.Fatalf("two labels: %q %q", d, h)
	}
	if d, h, _ := allImportDomain([]string{"lab.lan"}, "A.B.Lab.lan.", ""); d != "lab.lan" || h != "A.B" {
		t.Fatalf("%q %q", d, h)
	}
}
