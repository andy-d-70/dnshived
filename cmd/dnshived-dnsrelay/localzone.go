// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

// localNegTTL is short so that a name or address leased a moment ago is not remembered as missing.
const localNegTTL = 5

// parsePrefixes reads the served IPv4 subnets whose reverse names are answered here; unreadable ones are skipped.
func parsePrefixes(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// reverseZoneOf returns the reverse zone of qname when it is the reverse name of an address in a served subnet.
func reverseZoneOf(qname string, served []netip.Prefix) (string, bool) {
	rest, ok := strings.CutSuffix(qname, ".in-addr.arpa")
	if !ok || len(served) == 0 {
		return "", false
	}
	labels := strings.Split(rest, ".")
	if len(labels) != 4 {
		return "", false
	}
	var a [4]byte
	for i, l := range labels {
		n, err := strconv.ParseUint(l, 10, 8)
		if err != nil {
			return "", false
		}
		a[3-i] = byte(n)
	}
	for _, p := range served {
		if p.Contains(netip.AddrFrom4(a)) {
			keep := min(p.Bits()/8, 3)
			return strings.Join(labels[4-keep:], ".") + ".in-addr.arpa", true
		}
	}
	return "", false
}

// localZoneOf names the zone for which this relay is the last word on qname ("" = none). A server configured for
// the name itself wins over the served subnets.
func localZoneOf(qname string, served []netip.Prefix) string {
	r := activeRoutes.Load()
	if r != nil {
		for d := qname; d != ""; {
			if p, ok := r.domains[d]; ok {
				if len(p) == 0 {
					return d
				}
				return ""
			}
			_, d, _ = strings.Cut(d, ".")
		}
	}
	zone, ok := reverseZoneOf(qname, served)
	if !ok {
		return ""
	}
	return zone
}

// answerHere builds the reply for a query that must not be forwarded: a name of a local zone the table does not
// hold (NXDOMAIN, or no data for a held name), or no server to forward to (REFUSED, like dnsmasq).
func answerHere(query []byte, qname string, qtype uint16, held bool, served []netip.Prefix) ([]byte, bool) {
	qname = strings.ToLower(strings.TrimSuffix(qname, "."))
	if resp, ok := localhostReply(query, qname, qtype); ok {
		return resp, true
	}
	zone := localZoneOf(qname, served)
	rcode := byte(3)
	switch {
	case zone != "":
		if held {
			rcode = 0
		}
	case len(upstreamsFor(qname)) > 0:
		return nil, false
	case held:
		rcode = 0
	default:
		rcode = 5
	}
	end, ok := questionEndOffset(query)
	if !ok || end > len(query) {
		return nil, false
	}
	resp := append(make([]byte, 0, end+96), query[:end]...)
	resp[2] = resp[2]&0x01 | 0x80 | 0x04 // response, authoritative, recursion desired as asked
	resp[3] = 0x80 | rcode
	clear(resp[6:12])
	if zone == "" || qtype == 0 {
		return resp, true
	}
	return appendSOA(resp, zone), true
}

// appendSOA adds zone's SOA as the authority of a negative answer (RFC 2308 3).
func appendSOA(resp []byte, zone string) []byte {
	owner, err := encodeName(zone)
	if err != nil {
		return resp
	}
	mname, _ := encodeName("localhost")
	rname, _ := encodeName("nobody.invalid")
	rdata := append(append([]byte{}, mname...), rname...)
	for _, v := range []uint32{1, 1200, 300, 86400, localNegTTL} {
		rdata = binary.BigEndian.AppendUint32(rdata, v)
	}
	resp = append(resp, owner...)
	resp = binary.BigEndian.AppendUint16(resp, 6) // SOA
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, localNegTTL)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
	resp = append(resp, rdata...)
	binary.BigEndian.PutUint16(resp[8:10], 1)
	return resp
}

const localhostPTR = "1.0.0.127.in-addr.arpa"

var localhostPTR6 = "1." + strings.Repeat("0.", 31) + "ip6.arpa"

// localhostReply answers the loopback names here, never a resolver (RFC 6761 6.3).
func localhostReply(query []byte, qname string, qtype uint16) ([]byte, bool) {
	forward := qname == "localhost" || strings.HasSuffix(qname, ".localhost")
	if !forward && qname != localhostPTR && qname != localhostPTR6 {
		return nil, false
	}
	var rtype uint16
	var rdata []byte
	switch {
	case forward && qtype == 1:
		rtype, rdata = 1, []byte{127, 0, 0, 1}
	case forward && qtype == 28:
		rtype, rdata = 28, append(make([]byte, 15), 1)
	case !forward && qtype == 12:
		rtype = 12
		rdata, _ = encodeName("localhost")
	}
	end, ok := questionEndOffset(query)
	if !ok || end > len(query) {
		return nil, false
	}
	resp := append(make([]byte, 0, end+40), query[:end]...)
	resp[2] = resp[2]&0x01 | 0x80 | 0x04
	resp[3] = 0x80
	clear(resp[6:12])
	if rtype == 0 {
		zone := "localhost"
		switch qname {
		case localhostPTR, localhostPTR6:
			zone = qname
		}
		return appendSOA(resp, zone), true
	}
	resp[7] = 1
	resp = append(resp, 0xC0, 12)
	resp = binary.BigEndian.AppendUint16(resp, rtype)
	resp = append(resp, 0, 1, 0, 0, 0, 0)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
	resp = append(resp, rdata...)
	return resp, true
}
