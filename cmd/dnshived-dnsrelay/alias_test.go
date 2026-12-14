// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"testing"
)

func wireName(t *testing.T, name string) []byte {
	t.Helper()
	w, err := encodeName(name)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func aliasRR(owner []byte, typ uint16, rdata []byte) []byte {
	out := append([]byte(nil), owner...)
	out = binary.BigEndian.AppendUint16(out, typ)
	out = append(out, 0, 1, 0, 0, 0, 60)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

func message(t *testing.T, name string, rcode byte, an, ns int, rrs ...[]byte) []byte {
	m := []byte{0, 7, 0x81, 0x80 | rcode, 0, 1, 0, byte(an), 0, byte(ns), 0, 0}
	m = append(m, wireName(t, name)...)
	m = append(m, 0, 1, 0, 1)
	for _, rr := range rrs {
		m = append(m, rr...)
	}
	return m
}

// The target's answer is compressed; what is added to the local answer must not point into the wrong message.
func TestAddTarget_WritesNamesOutAndTakesTheRcode(t *testing.T) {
	local := message(t, "alias.home.lan", 0, 1, 0, aliasRR([]byte{0xc0, 12}, typeCNAME, wireName(t, "www.example.com")))
	question := []byte{0xc0, 12}
	upstream := message(t, "www.example.com", 0, 2, 0,
		aliasRR(question, typeCNAME, []byte{4, 'e', 'd', 'g', 'e', 0xc0, 16}),
		aliasRR([]byte{4, 'e', 'd', 'g', 'e', 0xc0, 16}, 1, []byte{192, 0, 2, 9}))
	out, ok := addTarget(local, upstream)
	if !ok {
		t.Fatal("refused")
	}
	if an := binary.BigEndian.Uint16(out[6:]); an != 3 {
		t.Fatalf("answers %d", an)
	}
	off, _ := questionEndOffset(out)
	var got []string
	for range 3 {
		owner, typ, _, _, rdata, next, ok := parseRR(out, off)
		if !ok {
			t.Fatalf("record at %d does not parse", off)
		}
		if typ == typeCNAME {
			target, _ := extractName(rdata, 0)
			got = append(got, owner+">"+target)
		} else {
			got = append(got, owner)
		}
		off = next
	}
	want := []string{"alias.home.lan>www.example.com", "www.example.com>edge.example.com", "edge.example.com"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("record %d: %s, want %s", i, got[i], want[i])
		}
	}
	if off != len(out) {
		t.Errorf("%d bytes left over", len(out)-off)
	}

	soa := append(append([]byte{2, 'n', 's', 0xc0, 12}, 0xc0, 12), make([]byte, 20)...)
	gone := message(t, "www.example.com", 3, 0, 1, aliasRR([]byte{0xc0, 16}, typeSOA, soa))
	withOwnOPT := append(append([]byte(nil), local...), 0, 0, typeOPT, 4, 208, 0, 0, 0, 0, 0, 0)
	withOwnOPT[11] = 1
	out, ok = addTarget(withOwnOPT, gone)
	if !ok || out[3]&0xf != 3 || binary.BigEndian.Uint16(out[8:]) != 1 || binary.BigEndian.Uint16(out[10:]) != 1 || !hasOPT(out) {
		t.Errorf("negative target: %v %x", ok, out)
	}
	if _, ok := addTarget(local, message(t, "www.example.com", 2, 0, 0)); ok {
		t.Error("a server failure was taken over as an answer")
	}
}

func TestValidateDNSResponse_DNAME(t *testing.T) {
	resp := message(t, "a.old.example", 0, 1, 0, aliasRR(wireName(t, "old.example"), typeDNAME, wireName(t, "new.example")))
	if !validateDNSResponse(resp, 7, "a.old.example", 1, 1) {
		t.Error("an answer that starts with the DNAME above the name was refused")
	}
	for _, owner := range []string{"other.example", "a.old.example.org", "ld.example"} {
		bad := message(t, "a.old.example", 0, 1, 0, aliasRR(wireName(t, owner), typeDNAME, wireName(t, "new.example")))
		if validateDNSResponse(bad, 7, "a.old.example", 1, 1) {
			t.Errorf("a DNAME of %s was accepted", owner)
		}
	}
}

func TestAdditionalProblem_HalfAnEDNSOption(t *testing.T) {
	q := message(t, "a.example", 0, 0, 0)
	q[2], q[3], q[11] = 0x01, 0, 1
	q = append(q, 0, 0, typeOPT, 4, 208, 0, 0, 0, 0, 0, 5, 0, 10, 0, 8, 1)
	resp := additionalProblem(q)
	if resp == nil || resp[3]&0xf != rcodeFormErr || !hasOPT(resp) {
		t.Errorf("answer %x", resp)
	}
}

func TestLocalhost_NegativeAnswerHasSOA(t *testing.T) {
	q := message(t, "localhost", 0, 0, 0)
	q[2], q[3] = 0x01, 0
	resp, ok := localhostReply(q, "localhost", 15)
	if !ok || binary.BigEndian.Uint16(resp[8:]) != 1 {
		t.Errorf("no SOA: %x", resp)
	}
}

func TestCompleteAlias_NobodyToAsk(t *testing.T) {
	local := message(t, "alias.home.lan", 0, 1, 0, aliasRR([]byte{0xc0, 12}, typeCNAME, wireName(t, "www.example.com")))
	if got := completeAlias(local, local, message(t, "www.example.com", rcodeRefused, 0, 0)); got[3]&0x0f != 0 || got[7] != 1 {
		t.Errorf("answer %x", got)
	}
}
