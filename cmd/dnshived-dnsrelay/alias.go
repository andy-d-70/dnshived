// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"time"

	"dnsrelay/dnsanswer"
)

const (
	typeNS    = 2
	typeCNAME = 5
	typePTR   = 12
	typeMX    = 15
	typeSRV   = 33
	typeDNAME = 39

	optRecordLen = 11 // an OPT record without options, as this server writes it
)

// aliasQuery is what is left to ask for a local answer that ends in a CNAME to a name held elsewhere
// (RFC 1034 4.3.2).
type aliasQuery struct {
	name  string // lower case
	query []byte // the client's query, asking for the target
	key   cacheKey
}

// newAliasQuery is nil-ok false when the answer goes out as it is: no recursion asked, or the target may not be
// asked on this network.
func newAliasQuery(local, query []byte, acl *resolvedACL) (aliasQuery, bool) {
	var a aliasQuery
	target := dnsanswer.AliasTarget(local)
	if target == nil || !questionIsRecursive(query) {
		return a, false
	}
	name, ok := extractName(target, 0)
	qnameEnd, ok2 := questionEndOffset(query)
	if !ok || !ok2 {
		return a, false
	}
	a.name = strings.ToLower(name)
	_, qtype, qclass, _ := parseQuestion(query)
	if aclDenies(acl, a.name, qtype) {
		return a, false
	}
	var err error
	if a.query, err = buildRewrittenQuery(query, qnameEnd, a.name, qtype, qclass); err != nil {
		return a, false
	}
	wire, _ := parseRawQName(a.query)
	opts := readQuery(a.query)
	a.key = cacheKey{qnameRaw: string(bytes.ToLower(wire)), qtype: qtype, qclass: qclass, do: opts.do, cd: opts.cd}
	return a, true
}

// stored is the target's answer as far as it is known without asking a resolver.
func (a aliasQuery) stored() ([]byte, bool) {
	if resp, ok := answerHere(a.query, a.name, a.key.qtype, isHeldAbove(a.name), localReverse()); ok {
		return resp, true
	}
	if readQuery(a.query).noCache {
		return nil, false
	}
	if isCacheableType(a.key.qtype) {
		if resp, ok := cacheGet(a.key); ok {
			cacheHits.Add(1)
			return resp, true
		}
		cacheMisses.Add(1)
	}
	if rcode, ok := cachedFailure(a.key, time.Now()); ok {
		return errorReply(a.query, rcode), true
	}
	return nil, false
}

// ask puts the target to the resolvers; nil when none answered.
func (a aliasQuery) ask(overTCP bool) []byte {
	q := bytes.Clone(a.query)
	binary.BigEndian.PutUint16(q, randomUint16())
	limitForwardedSize(q)
	noCache := readQuery(a.query).noCache
	qclass := a.key.qclass
	for _, pool := range orderedPools(time.Now(), upstreamsFor(a.name)) {
		var resp []byte
		var err error
		if !overTCP {
			if resp, _, err = pool.query(q, conf().Timeout.D()); err == nil && isTruncated(resp) {
				if full, terr := forwardTCP(pool.addr, pool.source, q, conf().TCPTimeout.D()); terr == nil {
					resp = full
				}
			}
		} else {
			resp, err = forwardTCP(pool.addr, pool.source, q, conf().TCPTimeout.D())
		}
		if err != nil || !validateDNSResponse(resp, binary.BigEndian.Uint16(q), a.name, a.key.qtype, qclass) {
			upstreamErrors.Add(1)
			continue
		}
		resp[3] &^= 0x20
		forwardedTotal.Add(1)
		if rebindBlocked(conf(), resp, a.name) {
			return errorReply(a.query, 0)
		}
		if !noCache {
			noteOutcome(a.key, a.query, resp)
			if stored, ttl, ok := cacheForm(resp, a.key.qtype); ok {
				cacheSet(a.key, stored, ttl)
			}
		}
		return resp
	}
	if !noCache {
		noteOutcome(a.key, a.query, nil)
	}
	return nil
}

// addTarget appends the target's records to the local answer, writing every name out in full, and takes over the
// response code. A negative answer brings its SOA.
func addTarget(local, target []byte) ([]byte, bool) {
	if len(local) < 12 || len(target) < 12 {
		return nil, false
	}
	rcode := target[3] & 0x0f
	if rcode != 0 && rcode != 3 {
		return nil, false
	}
	var opt []byte
	if binary.BigEndian.Uint16(local[10:]) == 1 && len(local) > 12+optRecordLen {
		local, opt = local[:len(local)-optRecordLen], local[len(local)-optRecordLen:]
	}
	out := append(make([]byte, 0, len(local)+len(target)+len(opt)), local...)
	off, ok := 12, true
	for range binary.BigEndian.Uint16(target[4:]) {
		if off, ok = skipRRName(target, off); !ok || off+4 > len(target) {
			return nil, false
		}
		off += 4
	}
	answers := int(binary.BigEndian.Uint16(target[6:]))
	authorities := int(binary.BigEndian.Uint16(target[8:]))
	added, soa := 0, 0
	for i := range answers + authorities {
		at, ok := skipRRName(target, off)
		if !ok || at+10 > len(target) {
			return nil, false
		}
		typ := binary.BigEndian.Uint16(target[at:])
		start, end := at+10, at+10+int(binary.BigEndian.Uint16(target[at+8:]))
		if end > len(target) {
			return nil, false
		}
		owner := off
		off = end
		if typ == typeOPT || i >= answers && (added > 0 || typ != typeSOA) {
			continue
		}
		name, ok := extractName(target, owner)
		if !ok {
			return nil, false
		}
		wire, err := encodeName(name)
		if err != nil {
			return nil, false
		}
		rdata, ok := plainRData(target, typ, start, end)
		if !ok {
			return nil, false
		}
		out = append(out, wire...)
		out = append(out, target[at:at+8]...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		out = append(out, rdata...)
		if i < answers {
			added++
		} else {
			soa++
		}
	}
	if len(out)+len(opt) > 65535 {
		return nil, false
	}
	binary.BigEndian.PutUint16(out[6:], binary.BigEndian.Uint16(out[6:])+uint16(added))
	binary.BigEndian.PutUint16(out[8:], uint16(soa))
	out[3] = out[3]&^0x0f | rcode
	return append(out, opt...), true
}

// plainRData is the record data at [start:end] of msg without compression pointers. Only the types of RFC 1035 and
// SRV may carry them (RFC 3597 4).
func plainRData(msg []byte, typ uint16, start, end int) ([]byte, bool) {
	var fixed, names int
	switch typ {
	case typeNS, typeCNAME, typePTR, typeDNAME:
		names = 1
	case typeMX:
		fixed, names = 2, 1
	case typeSRV:
		fixed, names = 6, 1
	case typeSOA:
		names = 2
	default:
		return msg[start:end], true
	}
	if start+fixed > end {
		return nil, false
	}
	out := append([]byte(nil), msg[start:start+fixed]...)
	off := start + fixed
	for range names {
		name, ok := extractName(msg, off)
		next, ok2 := skipName(msg, off)
		if !ok || !ok2 || next > end {
			return nil, false
		}
		wire, err := encodeName(name)
		if err != nil {
			return nil, false
		}
		out = append(out, wire...)
		off = next
	}
	return append(out, msg[off:end]...), true
}

// completeAlias is the answer for the client once the target's answer (nil = none) is at hand. Where nobody may be
// asked (REFUSED) the CNAME goes out alone.
func completeAlias(local, query, target []byte) []byte {
	if target != nil {
		if len(target) >= 4 && target[3]&0x0f == rcodeRefused {
			return local
		}
		if out, ok := addTarget(local, target); ok {
			return out
		}
	}
	return errorReply(query, rcodeServFail)
}

// serveAliasUDP answers from what is stored at once, else asks the resolver under the same limits as a forward.
func serveAliasUDP(conn *net.UDPConn, local, query []byte, client *net.UDPAddr, acl *resolvedACL) {
	a, ok := newAliasQuery(local, query, acl)
	if !ok {
		sendUDPReply(conn, client, local)
		return
	}
	if target, ok := a.stored(); ok {
		sendUDPReply(conn, client, fitUDP(completeAlias(local, query, target), readQueryLimit(query)))
		return
	}
	release, ok := admitForward(client.IP, acl)
	if !ok {
		return
	}
	local, query = bytes.Clone(local), bytes.Clone(query)
	forwardWG.Add(1)
	go func() {
		defer forwardWG.Done()
		defer release()
		defer recoverQuery()
		sendUDPReply(conn, client, fitUDP(completeAlias(local, query, a.ask(false)), readQueryLimit(query)))
	}()
}

// aliasTCP is the answer for a TCP client; false closes the connection, as for any forward it cannot wait for.
func aliasTCP(local, query []byte, client net.IP, acl *resolvedACL, deadline time.Time) ([]byte, bool) {
	a, ok := newAliasQuery(local, query, acl)
	if !ok {
		return local, true
	}
	if target, ok := a.stored(); ok {
		return completeAlias(local, query, target), true
	}
	if !paceForward(client, deadline) {
		return nil, false
	}
	if !acquireOutstanding() {
		droppedTotal.Add(1)
		return errorReply(query, rcodeServFail), true
	}
	defer releaseOutstanding()
	return completeAlias(local, query, a.ask(true)), true
}
