// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"strings"
)

const (
	haikuName  = "is.it.dns"
	classCHAOS = 3
	typeTXT    = 16
)

var haikuLines = [...]string{"It's not DNS.", "There's no way it's DNS.", "It was DNS."}

// haikuReply answers "dig chaos txt is.it.dns". The CHAOS class carries no real data, so no client asks by chance.
func haikuReply(query []byte, qname string, qtype, qclass uint16) ([]byte, bool) {
	if qclass != classCHAOS || qtype != typeTXT || !strings.EqualFold(qname, haikuName) {
		return nil, false
	}
	end, ok := questionEndOffset(query)
	if !ok || end > len(query) {
		return nil, false
	}
	resp := make([]byte, end, end+96)
	copy(resp, query[:end])
	// RD and CD are copied (RFC 1035 4.1.1, RFC 4035 3.2.2); RA says this server recurses.
	const response, authoritative, recursionDesired, recursionAvailable, checkingDisabled = 0x8000, 0x0400, 0x0100, 0x0080, 0x0010
	copied := binary.BigEndian.Uint16(query[2:]) & (recursionDesired | checkingDisabled)
	binary.BigEndian.PutUint16(resp[2:], response|authoritative|recursionAvailable|copied)
	binary.BigEndian.PutUint16(resp[6:], 0)
	binary.BigEndian.PutUint16(resp[8:], 0)
	binary.BigEndian.PutUint16(resp[10:], 0)

	version, dnssecOK, edns := queryOPT(query, end)
	if edns && version != 0 {
		// BADVERS (16): the upper bits live in the OPT record, the header RCODE stays 0 (RFC 6891 6.1.3).
		resp[11] = 1
		return append(resp, 0, 0, 41, 0x04, 0xD0, 1, 0, 0, 0, 0, 0), true
	}
	resp[7] = 1 // one answer

	length := 0
	for _, line := range haikuLines {
		length += 1 + len(line)
	}
	// name (pointer to the question), type, class, TTL 0, length
	resp = append(resp, 0xC0, 12, 0, typeTXT, 0, classCHAOS, 0, 0, 0, 0, byte(length>>8), byte(length))
	for _, line := range haikuLines {
		resp = append(append(resp, byte(len(line))), line...)
	}
	if edns {
		resp[11] = 1
		resp = append(resp, 0, 0, 41, 0x04, 0xD0, 0, 0, dnssecOK, 0, 0, 0)
	}
	return resp, true
}

// queryOPT reads the EDNS version and the DNSSEC OK bit of a query that carries no answer or authority records.
func queryOPT(query []byte, offset int) (version, dnssecOK byte, found bool) {
	if binary.BigEndian.Uint16(query[6:]) != 0 || binary.BigEndian.Uint16(query[8:]) != 0 {
		return 0, 0, false
	}
	for range binary.BigEndian.Uint16(query[10:]) {
		_, rtype, _, ttl, _, next, ok := parseRR(query, offset)
		if !ok {
			return 0, 0, false
		}
		if rtype == 41 {
			return byte(ttl >> 16), byte(ttl>>8) & 0x80, true
		}
		offset = next
	}
	return 0, 0, false
}
