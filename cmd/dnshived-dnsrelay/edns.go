// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "encoding/binary"

// withOPT completes a reply built here for a query that carries an OPT record: the reply carries one too, and an
// EDNS version other than 0 gets BADVERS with the question alone (RFC 6891 6.1.1, 6.1.3).
func withOPT(resp, query []byte) []byte {
	end, ok := questionEndOffset(query)
	if !ok || end > len(query) || len(resp) < 12 {
		return resp
	}
	version, dnssecOK, edns := queryOPT(query, end)
	if !edns {
		return resp
	}
	extended := byte(0)
	if version != 0 {
		qend, ok := questionEndOffset(resp)
		if !ok || qend > len(resp) {
			return resp
		}
		resp = resp[:qend]
		resp[3] &^= 0x0F
		clear(resp[6:12])
		extended = 1
	}
	binary.BigEndian.PutUint16(resp[10:12], binary.BigEndian.Uint16(resp[10:12])+1)
	return append(resp, 0, 0, typeOPT, ednsUDPSize>>8, ednsUDPSize&0xff, extended, 0, dnssecOK, 0, 0, 0)
}

// errorReply answers query with rcode and nothing but its question.
func errorReply(query []byte, rcode byte) []byte {
	end, ok := questionEndOffset(query)
	if !ok || end > len(query) {
		end = len(query)
	}
	resp := append(make([]byte, 0, end+11), query[:end]...)
	if len(resp) < 12 {
		return resp
	}
	resp[2] = resp[2]&0x79 | 0x80 // response; opcode and recursion desired as asked
	resp[3] = 0x80 | resp[3]&0x10 | rcode
	clear(resp[6:12])
	return withOPT(resp, query)
}
