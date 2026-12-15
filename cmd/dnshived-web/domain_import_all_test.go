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

func TestAllImportReadsHostDomainAddressColumns(t *testing.T) {
	domains := []config.LocalDomain{{Name: "lab.lan"}}
	text := "ap-01 lab.lan 10.20.30.101\nap-02 lab.lan 10.20.30.102\nap-03 other.example 10.20.31.5\nfoo 300 A 10.1.1.1"
	plan := planAllImport(domains, "", text)
	by := map[string]*allImportGroup{}
	for _, g := range plan.Groups {
		by[g.Domain] = g
	}
	if g := by["lab.lan"]; g == nil || g.New != 2 {
		t.Fatalf("lab.lan: %+v / skipped %+v", g, plan.Skipped)
	}
	if g := by["other.example"]; g == nil || !g.NewDomain || g.New != 1 {
		t.Fatalf("other.example: %+v", g)
	}
	if len(plan.Skipped) != 1 {
		t.Fatalf("the bare zone line has no domain: %+v", plan.Skipped)
	}
}

func TestAllImportReadsThePfSenseHostOverrideCopy(t *testing.T) {
	text := "ap-01    site.example    10.20.201.101         \nap-02\tsite.example\t10.20.201.102\t\t\nap-03 site.example 10.20.201.103 access point 3\n"
	plan := planAllImport(nil, "", text)
	if len(plan.Groups) != 1 || plan.Groups[0].Domain != "site.example" || !plan.Groups[0].NewDomain || plan.Groups[0].New != 3 || len(plan.Skipped) != 0 {
		t.Fatalf("%+v skipped %+v", plan.Groups, plan.Skipped)
	}
	if r := plan.Groups[0].Rows[0]; r.Line != "A|ap-01|10.20.201.101" {
		t.Fatalf("%+v", r)
	}
}

func TestAllImportSubdomainsAndHostsNamedLikeTypes(t *testing.T) {
	for _, text := range []string{"hostname.x.foo.bar 10.0.0.1\na.foo.bar 10.0.0.2", "a.foo.bar 10.0.0.2\nhostname.x.foo.bar 10.0.0.1"} {
		plan := planAllImport(nil, "", text)
		if len(plan.Groups) != 1 || plan.Groups[0].Domain != "foo.bar" || plan.Groups[0].New != 2 {
			t.Fatalf("the order of the lines must not matter: %+v", plan.Groups)
		}
		lines := ""
		for _, r := range plan.Groups[0].Rows {
			lines += r.Line + ";"
		}
		if !strings.Contains(lines, "A|a|10.0.0.2") || !strings.Contains(lines, "A|hostname.x|10.0.0.1") {
			t.Fatalf("%s", lines)
		}
	}
	plan := planAllImport([]config.LocalDomain{{Name: "foo.bar"}}, "", "hostname.x.foo.bar 10.0.0.1")
	if len(plan.Groups) != 1 || plan.Groups[0].NewDomain || plan.Groups[0].Rows[0].Line != "A|hostname.x|10.0.0.1" {
		t.Fatalf("below an existing domain the labels stay in the host: %+v", plan.Groups)
	}
	for line, host := range map[string]string{"mx IN MX 10 mail.foo.bar.": "|mx|", "txt 300 IN A 10.0.0.9": "|txt|"} {
		rows := parseImport("foo.bar", nil, line)
		if len(rows) != 1 || rows[0].Status != "new" || !strings.Contains(rows[0].Line, host) {
			t.Fatalf("%q: %+v", line, rows)
		}
	}
}

func TestAllImportTakesTheDomainColumnAsWritten(t *testing.T) {
	existing := []config.LocalDomain{{Name: "foo.bar", Records: []config.LocalDomainHost{{Host: "web.x", Type: "A", Value: "10.0.0.50"}}}}
	text := "host1.x foo.bar 10.0.0.1\nhostname x.foo.bar 10.0.0.2\nweb x.foo.bar 10.0.0.60\nhostname.x foo.bar 10.0.0.3"
	plan := planAllImport(existing, "", text)
	by := map[string]*allImportGroup{}
	for _, g := range plan.Groups {
		by[g.Domain] = g
	}
	if g := by["foo.bar"]; g == nil || g.NewDomain || g.New != 2 || g.Rows[0].Line != "A|host1.x|10.0.0.1" {
		t.Fatalf("the host column keeps its dots: %+v", g)
	}
	g := by["x.foo.bar"]
	if g == nil || !g.NewDomain || g.Rows[0].Line != "A|hostname|10.0.0.2" || g.Rows[0].Status != "conflict" {
		t.Fatalf("the domain column names the domain: %+v", g)
	}
	if len(g.Notes) != 1 || !strings.Contains(g.Notes[0], "below foo.bar") {
		t.Fatalf("a domain below another one is noted: %v", g.Notes)
	}
	if g.Rows[1].Status != "conflict" || !strings.Contains(g.Rows[1].Note, "foo.bar") {
		t.Fatalf("web.x.foo.bar is already in foo.bar: %+v", g.Rows[1])
	}
	if g.New != 0 {
		t.Fatalf("conflicts are not counted as new: %d", g.New)
	}
	if by["foo.bar"].New != 2 || by["foo.bar"].Rows[1].Line != "A|hostname.x|10.0.0.3" {
		t.Fatalf("%+v", by["foo.bar"].Rows)
	}
	if g.Rows[0].Status != "conflict" {
		t.Fatalf("hostname.x.foo.bar would exist in both domains: %+v", g.Rows[0])
	}
}

func TestAllImportNeverPanicsOnOddNames(t *testing.T) {
	for _, name := range []string{"İ.example.lan", "a..b.lan", ".lan", "..", "a.", "İİİİ.b.c", "x.\u212a.lan"} {
		plan := planAllImport(nil, "", name+" 10.0.0.1\n"+name+" lab.lan 10.0.0.2")
		_ = plan
	}
}
