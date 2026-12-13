// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"testing"
)

func query(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	wire, err := encodeName(name)
	if err != nil {
		t.Fatal(err)
	}
	q := []byte{0xab, 0xcd, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, wire...)
	q = binary.BigEndian.AppendUint16(q, qtype)
	return binary.BigEndian.AppendUint16(q, 1)
}

func TestAnswerHere(t *testing.T) {
	old := activeRoutes.Load()
	t.Cleanup(func() { activeRoutes.Store(old) })
	up := []*upstreamPool{{}}
	reverse := parsePrefixes([]string{"172.19.4.0/24", "192.168.21.0/26", "nonsense"})
	for _, tc := range []struct {
		name, qname string
		qtype       uint16
		held        bool
		routes      *routes
		rcode       int // -1: forwarded
		soa         string
	}{
		{name: "normal name is forwarded", qname: "www.example.org", qtype: 1, routes: &routes{defaults: up}, rcode: -1},
		{name: "address of a served subnet", qname: "9.4.19.172.in-addr.arpa", qtype: 12, routes: &routes{defaults: up}, rcode: 3, soa: "4.19.172.in-addr.arpa"},
		{name: "held reverse name", qname: "9.4.19.172.in-addr.arpa", qtype: 16, held: true, routes: &routes{defaults: up}, rcode: 0, soa: "4.19.172.in-addr.arpa"},
		{name: "outside the /26", qname: "200.21.168.192.in-addr.arpa", qtype: 12, routes: &routes{defaults: up}, rcode: -1},
		{name: "other private subnet goes upstream", qname: "9.5.19.172.in-addr.arpa", qtype: 12, routes: &routes{defaults: up}, rcode: -1},
		{name: "own server for that zone wins", qname: "9.4.19.172.in-addr.arpa", qtype: 12,
			routes: &routes{defaults: up, domains: map[string][]*upstreamPool{"19.172.in-addr.arpa": up}}, rcode: -1},
		{name: "local-only domain", qname: "nas.lan", qtype: 1, routes: &routes{defaults: up, domains: map[string][]*upstreamPool{"lan": nil}}, rcode: 3, soa: "lan"},
		{name: "no servers at all", qname: "www.example.org", qtype: 1, routes: &routes{}, rcode: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			activeRoutes.Store(tc.routes)
			resp, ok := answerHere(query(t, tc.qname, tc.qtype), tc.qname, tc.qtype, tc.held, reverse)
			if ok == (tc.rcode < 0) {
				t.Fatalf("answered here = %v", ok)
			}
			if !ok {
				return
			}
			if got := int(resp[3] & 0x0f); got != tc.rcode || resp[2]&0x80 == 0 {
				t.Fatalf("rcode %d, flags %x", got, resp[2])
			}
			nscount := binary.BigEndian.Uint16(resp[8:10])
			if tc.soa == "" {
				if nscount != 0 {
					t.Fatal("unexpected authority record")
				}
				return
			}
			end, _ := questionEndOffset(resp)
			owner, _ := extractName(resp, end)
			if nscount != 1 || owner != tc.soa && owner != tc.soa+"." {
				t.Fatalf("SOA of %q (%d records), want %q", owner, nscount, tc.soa)
			}
			if _, _, _, ttl, rdata, _, ok := parseRR(resp, end); !ok || ttl != localNegTTL || binary.BigEndian.Uint32(rdata[len(rdata)-4:]) != localNegTTL {
				t.Fatalf("negative TTL %d", ttl)
			}
		})
	}
}
