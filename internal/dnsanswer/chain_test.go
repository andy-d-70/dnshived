// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsanswer

import "testing"

func chainTable(t *testing.T) *Table {
	t.Helper()
	b := NewBuilder()
	if err := b.AddZone("home.lan", false); err != nil {
		t.Fatal(err)
	}
	add := func(owner string, typ uint16, rdata []byte) {
		if err := b.Add(RR{Owner: owner, Type: typ, TTL: 60, RData: rdata}); err != nil {
			t.Fatal(err)
		}
	}
	cname := func(owner, target string) {
		w, err := ToWire(target)
		if err != nil {
			t.Fatal(err)
		}
		add(owner, TypeCNAME, w)
	}
	add("v4.home.lan", TypeA, []byte{192, 0, 2, 1})
	add("*.wild.home.lan", TypeA, []byte{192, 0, 2, 2})
	add("deep.ent.home.lan", TypeA, []byte{192, 0, 2, 3})
	cname("gone.home.lan", "missing.home.lan")
	cname("notype.home.lan", "v4.home.lan")
	cname("towild.home.lan", "x.wild.home.lan")
	cname("toent.home.lan", "ent.home.lan")
	cname("ext.home.lan", "www.example.com")
	cname("twice.home.lan", "ext.home.lan")
	tab, err := b.Build(7, 60)
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

// RFC 6604 3 and RFC 2308 2: the response code follows the end of the chain, and a negative end carries the SOA.
func TestRespond_ChainEnds(t *testing.T) {
	tab := chainTable(t)
	for _, c := range []struct {
		name          string
		qtype         uint16
		status        Status
		rcode, an, ns int
	}{
		{"gone.home.lan", TypeA, Answered, 3, 1, 1},
		{"notype.home.lan", 28, Answered, 0, 1, 1},
		{"notype.home.lan", TypeA, Answered, 0, 2, 0},
		{"towild.home.lan", TypeA, Answered, 0, 2, 0},
		{"toent.home.lan", TypeA, Answered, 0, 1, 1},
		{"ext.home.lan", TypeA, Alias, 0, 1, 0},
		{"twice.home.lan", TypeA, Alias, 0, 2, 0},
		{"twice.home.lan", TypeCNAME, Answered, 0, 1, 0},
		{"home.lan", typeSOA, Answered, 0, 1, 0},
		{"HOME.lan", typeSOA, Answered, 0, 1, 0},
		{"v4.home.lan", typeSOA, Answered, 0, 0, 1},
	} {
		resp, st := tab.Respond(mkQuery(c.name, c.qtype, false, 0), nil, false)
		if st != c.status {
			t.Fatalf("%s/%d: status %d, want %d", c.name, c.qtype, st, c.status)
		}
		if got := [3]int{int(resp[3] & 0xf), int(be.Uint16(resp[6:])), int(be.Uint16(resp[8:]))}; got != [3]int{c.rcode, c.an, c.ns} {
			t.Errorf("%s/%d: rcode, answers, authority = %v, want %v", c.name, c.qtype, got, [3]int{c.rcode, c.an, c.ns})
		}
	}
	resp, _ := tab.Respond(mkQuery("twice.home.lan", TypeA, true, 1232), nil, false)
	want, _ := ToWire("www.example.com")
	if got := AliasTarget(resp); string(got) != string(want) {
		t.Errorf("alias target %q, want %q", got, want)
	}
}
