// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"strings"
	"testing"
)

func haikuQuery(t *testing.T, name string, qtype, qclass uint16, edns bool) []byte {
	t.Helper()
	q := []byte{0xab, 0xcd, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(append(q, byte(len(label))), label...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, qtype)
	q = binary.BigEndian.AppendUint16(q, qclass)
	if edns {
		q[11] = 1
		q = append(q, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0)
	}
	return q
}

func ask(q []byte) ([]byte, bool) {
	name, qtype, qclass, ok := parseQuestion(q)
	if !ok {
		return nil, false
	}
	return haikuReply(q, name, qtype, qclass)
}

func TestHaiku(t *testing.T) {
	for _, edns := range []bool{false, true} {
		q := haikuQuery(t, "Is.IT.dns", typeTXT, classCHAOS, edns)
		resp, ok := ask(q)
		if !ok {
			t.Fatal("not answered")
		}
		if resp[0] != 0xab || resp[1] != 0xcd || binary.BigEndian.Uint16(resp[2:]) != 0x8580 {
			t.Errorf("header %x", resp[:12])
		}
		end, _ := questionEndOffset(q)
		if string(resp[12:end]) != string(q[12:end]) {
			t.Error("the question must come back as asked")
		}
		_, rtype, rclass, ttl, rdata, next, ok := parseRR(resp, end)
		if !ok || rtype != typeTXT || rclass != classCHAOS || ttl != 0 {
			t.Fatalf("record: %v %d %d %d", ok, rtype, rclass, ttl)
		}
		var lines []string
		for i := 0; i < len(rdata); i += 1 + int(rdata[i]) {
			lines = append(lines, string(rdata[i+1:i+1+int(rdata[i])]))
		}
		if strings.Join(lines, "|") != "It's not DNS.|There's no way it's DNS.|It was DNS." {
			t.Errorf("lines %q", lines)
		}
		if want := uint16(0); !edns && (binary.BigEndian.Uint16(resp[10:]) != want || next != len(resp)) {
			t.Error("no OPT was asked for")
		}
		if edns && (!hasOPT(resp) || len(resp) != next+11) {
			t.Error("the OPT must be echoed")
		}
		if len(resp) > 128 {
			t.Errorf("%d bytes: keep it too small to be worth abusing", len(resp))
		}
	}
}

func TestHaikuOnlyForItsOwnQuestion(t *testing.T) {
	for name, q := range map[string][]byte{
		"internet class": haikuQuery(t, haikuName, typeTXT, 1, false),
		"other type":     haikuQuery(t, haikuName, 1, classCHAOS, false),
		"other name":     haikuQuery(t, "version.bind", typeTXT, classCHAOS, false),
		"subdomain":      haikuQuery(t, "x."+haikuName, typeTXT, classCHAOS, false),
	} {
		if _, ok := ask(q); ok {
			t.Errorf("%s must be left alone", name)
		}
	}
}

func TestHaikuFlagsAndEDNSFollowTheRFCs(t *testing.T) {
	q := haikuQuery(t, haikuName, typeTXT, classCHAOS, true)
	q[3] |= 0x10 // CD
	opt := len(q) - 11
	q[opt+7] = 0x80 // DO
	resp, ok := ask(q)
	if !ok || binary.BigEndian.Uint16(resp[2:])&0x0030 != 0x0010 {
		t.Errorf("CD copied, AD never set: %x", resp[2:4])
	}
	if got := resp[len(resp)-4]; got != 0x80 {
		t.Errorf("the DNSSEC OK bit must be copied (RFC 3225): %x", got)
	}
	q[opt+6] = 1 // EDNS version 1
	resp, ok = ask(q)
	end, _ := questionEndOffset(q)
	if !ok || resp[3]&0x0F != 0 || binary.BigEndian.Uint16(resp[6:]) != 0 || len(resp) != end+11 || resp[end+5] != 1 || resp[end+6] != 0 {
		t.Errorf("an unknown EDNS version gets BADVERS and no data: %x", resp)
	}
}
