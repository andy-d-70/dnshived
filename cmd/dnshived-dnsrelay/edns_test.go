// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func ednsQuery(name string, version byte) []byte {
	q := testQuery(7, name)
	q[11] = 1
	return append(q, 0, 0, typeOPT, 0x10, 0, 0, version, 0x80, 0, 0, 0)
}

// wantOPT checks the record counts and the trailing OPT of a locally built reply (RFC 6891).
func wantOPT(t *testing.T, what string, resp []byte, rcode byte, extended byte) {
	t.Helper()
	if len(resp) < 23 || resp[2]&0x80 == 0 || resp[3]&0x0F != rcode {
		t.Fatalf("%s: %x", what, resp)
	}
	opt := resp[len(resp)-11:]
	if binary.BigEndian.Uint16(resp[10:12]) != 1 || opt[0] != 0 || opt[2] != typeOPT || opt[5] != extended || opt[6] != 0 || opt[7] != 0x80 {
		t.Fatalf("%s: additional section %x", what, resp)
	}
}

func TestLocallyBuiltRepliesCarryOPT(t *testing.T) {
	served := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	q := ednsQuery("9.2.0.192.in-addr.arpa", 0)
	resp, ok := answerHere(q, "9.2.0.192.in-addr.arpa", 12, false, served)
	if !ok {
		t.Fatal("not answered here")
	}
	wantOPT(t, "local zone", withOPT(resp, q), 3, 0)

	q = ednsQuery("example", 0)
	end, _ := questionEndOffset(q)
	wantOPT(t, "rewrite", withOPT(makeSynthesizedAnswer(q, end, net.IPv4(192, 0, 2, 1), 60, true), q), 0, 0)
	wantOPT(t, "refused", makeRefused(q), 5, 0)
	wantOPT(t, "servfail", makeServFail(q), 2, 0)

	bad := ednsQuery("example", 1)
	resp = withOPT(makeSynthesizedAnswer(bad, end, net.IPv4(192, 0, 2, 1), 60, true), bad)
	wantOPT(t, "badvers", resp, 0, 1)
	if binary.BigEndian.Uint16(resp[6:8]) != 0 || len(resp) != end+11 {
		t.Fatalf("badvers carries the question alone: %x", resp)
	}

	plain := testQuery(1, "example")
	if got := makeRefused(plain); len(got) != len(plain) || got[11] != 0 {
		t.Fatalf("no OPT asked, none given: %x", got)
	}
}
