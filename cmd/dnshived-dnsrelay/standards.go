// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"sync"
	"time"

	"dnsrelay/dnsanswer"
)

const (
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNotImp   = 4
	rcodeRefused  = 5
)

const (
	maxUDPAnswer    = dnsanswer.MaxUDP // larger answers may arrive in fragments
	maxAdditional   = 8
	extendedBadVers = 1
)

// queryProblem is how a message that validateDNSQuery refuses is answered: a header with FORMERR or NOTIMP
// (RFC 1035 4.1.1, RFC 9619). Nil for what must not be answered: too short to carry a header, or a response.
func queryProblem(msg []byte) []byte {
	if len(msg) < 12 || msg[2]&0x80 != 0 {
		return nil
	}
	rcode := byte(rcodeFormErr)
	if msg[2]&0x78 != 0 {
		rcode = rcodeNotImp
	}
	resp := make([]byte, 12, 23)
	copy(resp, msg[:4])
	resp[2] = msg[2]&0x79 | 0x80
	resp[3] = 0x80 | msg[3]&0x10 | rcode
	return resp
}

// additionalProblem is how a well-formed question with unusable records after it is answered, nil when there is
// nothing wrong: FORMERR for answers or authority in a query and for a second OPT record, BADVERS for an EDNS version
// other than 0 (RFC 6891 6.1.1, 6.1.3).
func additionalProblem(msg []byte) []byte {
	end, ok := questionEndOffset(msg)
	if !ok || end > len(msg) {
		return errorReply(msg, rcodeFormErr)
	}
	_, qtype, _, _ := parseQuestion(msg)
	an, ns, ar := binary.BigEndian.Uint16(msg[6:]), binary.BigEndian.Uint16(msg[8:]), int(binary.BigEndian.Uint16(msg[10:]))
	if an != 0 || ns != 0 && qtype != dnsanswer.TypeIXFR || ar > maxAdditional {
		return errorReply(msg, rcodeFormErr)
	}
	seen, version := false, byte(0)
	for i, off := 0, end; i < int(ns)+ar; i++ {
		at, ok := skipRRName(msg, off)
		if !ok || at+10 > len(msg) {
			return errorReply(msg, rcodeFormErr)
		}
		next := at + 10 + int(binary.BigEndian.Uint16(msg[at+8:]))
		if next > len(msg) {
			return errorReply(msg, rcodeFormErr)
		}
		if binary.BigEndian.Uint16(msg[at:]) == typeOPT {
			if seen {
				return errorReply(msg, rcodeFormErr)
			}
			seen, version = true, msg[at+5]
			if !wholeOptions(msg[at+10 : next]) {
				return errorReply(msg, rcodeFormErr)
			}
		}
		off = next
	}
	if version != 0 {
		resp := append([]byte(nil), msg[:end]...)
		resp[2] = resp[2]&0x79 | 0x80
		resp[3] = 0x80 | resp[3]&0x10
		clear(resp[6:12])
		resp[11] = 1
		return append(resp, 0, 0, typeOPT, ednsUDPSize>>8, ednsUDPSize&0xff, extendedBadVers, 0, 0, 0, 0, 0)
	}
	return nil
}

// wholeOptions reports whether the data of an OPT record is a list of complete options (RFC 6891 7).
func wholeOptions(b []byte) bool {
	for len(b) >= 4 {
		n := 4 + int(binary.BigEndian.Uint16(b[2:]))
		if n > len(b) {
			return false
		}
		b = b[n:]
	}
	return len(b) == 0
}

// limitForwardedSize lowers the size a client's OPT record asks the resolver for to what may be sent back over UDP.
func limitForwardedSize(query []byte) {
	end, ok := questionEndOffset(query)
	for off := end; ok && off < len(query); {
		var at int
		if at, ok = skipRRName(query, off); !ok || at+10 > len(query) {
			return
		}
		if binary.BigEndian.Uint16(query[at:]) == typeOPT && binary.BigEndian.Uint16(query[at+2:]) > maxUDPAnswer {
			binary.BigEndian.PutUint16(query[at+2:], maxUDPAnswer)
		}
		off = at + 10 + int(binary.BigEndian.Uint16(query[at+8:]))
	}
}

// fitUDP is resp as it may be sent to the client over UDP: what exceeds the size its query allows goes out as the
// question alone with TC set, so that it asks again over TCP (RFC 1035 4.2.1).
func fitUDP(resp []byte, o queryOpts) []byte {
	limit := o.udpSize
	if len(resp) <= limit {
		return resp
	}
	end, ok := questionEndOffset(resp)
	if !ok || end > len(resp) {
		return resp
	}
	resp = resp[:end]
	resp[2] |= 0x02
	clear(resp[6:12])
	if o.edns {
		resp[11] = 1
		resp = append(resp, 0, 0, typeOPT, ednsUDPSize>>8, ednsUDPSize&0xff, 0, 0, 0, 0, 0, 0)
	}
	return resp
}

// Resolution failures are remembered per question so that repeats are not sent on (RFC 9520 3.2). The period starts
// at the configured minimum and doubles while the question keeps failing.
const (
	maxFailureTTL    = 30 * time.Second
	maxFailures      = 10000
	failureRemembers = time.Minute // how long after expiry a new failure still counts as the same trouble
)

type failure struct {
	expires time.Time
	period  time.Duration
	rcode   byte
}

var failures = struct {
	sync.Mutex
	m map[cacheKey]failure
}{m: map[cacheKey]failure{}}

// cachedFailure is the rcode to answer with while the question's failure is still held.
func cachedFailure(k cacheKey, now time.Time) (byte, bool) {
	failures.Lock()
	defer failures.Unlock()
	f, ok := failures.m[k]
	if !ok || !now.Before(f.expires) {
		return 0, false
	}
	return f.rcode, true
}

func rememberFailure(k cacheKey, rcode byte, least time.Duration, now time.Time) {
	least = min(max(least, time.Second), maxFailureTTL)
	failures.Lock()
	defer failures.Unlock()
	f, known := failures.m[k]
	switch {
	case known && now.Before(f.expires):
		return // another query for it, sent on before the first answer came
	case known && now.Sub(f.expires) < failureRemembers:
		f.period = min(2*f.period, maxFailureTTL)
	default:
		f.period = least
	}
	if !known && len(failures.m) >= maxFailures {
		for old := range failures.m {
			delete(failures.m, old)
			break
		}
	}
	f.expires, f.rcode = now.Add(f.period), rcode
	failures.m[k] = f
}

func forgetFailure(k cacheKey) {
	failures.Lock()
	defer failures.Unlock()
	delete(failures.m, k)
}

func flushFailures() {
	failures.Lock()
	defer failures.Unlock()
	clear(failures.m)
}

// noteOutcome records what the resolver's answer to a query says about the question. A query without recursion
// desired proves nothing: a resolver may refuse it and still answer everybody else.
func noteOutcome(k cacheKey, query, resp []byte) {
	if !questionIsRecursive(query) {
		return
	}
	if resp == nil {
		rememberFailure(k, rcodeServFail, conf().failureMinimum(), time.Now())
		return
	}
	if len(resp) >= 4 {
		if rc := resp[3] & 0x0f; rc == rcodeServFail || rc == rcodeRefused {
			rememberFailure(k, rc, conf().failureMinimum(), time.Now())
			return
		}
	}
	forgetFailure(k)
}

func (c *Config) failureMinimum() time.Duration {
	return time.Duration(c.FailureCacheSeconds) * time.Second
}

const (
	tcpIdleTimeout = 30 * time.Second
	tcpMaxLifetime = 10 * time.Minute
)

// tcpDeadline is when a connection that has just been opened or has just asked must be closed without a further
// query (RFC 7766 6.2.3).
func tcpDeadline(opened, now time.Time) time.Time {
	d := now.Add(tcpIdleTimeout)
	if end := opened.Add(tcpMaxLifetime); end.Before(d) {
		return end
	}
	return d
}

func questionIsRecursive(query []byte) bool {
	return len(query) >= 12 && binary.BigEndian.Uint16(query[2:4])&0x0100 != 0
}

// readQueryLimit is what the query says about the answer's size, also where readQuery gives up early.
func readQueryLimit(query []byte) queryOpts {
	o := queryOpts{udpSize: plainUDPSize}
	end, ok := questionEndOffset(query)
	if !ok || end > len(query) {
		return o
	}
	for off := end; off < len(query); {
		at, ok := skipRRName(query, off)
		if !ok || at+10 > len(query) {
			break
		}
		if binary.BigEndian.Uint16(query[at:]) == typeOPT {
			o.edns, o.udpSize = true, min(max(int(binary.BigEndian.Uint16(query[at+2:])), plainUDPSize), maxUDPAnswer)
		}
		off = at + 10 + int(binary.BigEndian.Uint16(query[at+8:]))
	}
	return o
}
