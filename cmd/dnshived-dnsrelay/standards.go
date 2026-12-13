// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNotImp   = 4
	rcodeRefused  = 5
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
