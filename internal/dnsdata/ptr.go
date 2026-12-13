// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"strings"

	"dnshived/internal/dnsanswer"
)

// maxPTRNames bounds the generated reverse records of one address; a blocklist points thousands of names at one.
const maxPTRNames = 64

// PTRCount counts the reverse records generated per reverse name.
type PTRCount map[string]int

// Room reports whether rev may get one more name; the unspecified addresses get only one.
func (c PTRCount) Room(rev string) bool {
	if n := c[rev]; n == 0 {
		return true
	} else if n >= maxPTRNames {
		return false
	}
	return rev != "0.0.0.0.in-addr.arpa" && !strings.HasPrefix(rev, "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.")
}

// Add counts one more name of rev.
func (c PTRCount) Add(rev string) { c[rev]++ }

// equalPTRTTL gives the reverse records of one name the lowest of their TTLs (RFC 2181 5.2).
func equalPTRTTL(rrs []dnsanswer.RR) {
	low := map[string]uint32{}
	for _, rr := range rrs {
		if t, ok := low[rr.Owner]; rr.Type == dnsanswer.TypePTR && (!ok || rr.TTL < t) {
			low[rr.Owner] = rr.TTL
		}
	}
	for i := range rrs {
		if rrs[i].Type == dnsanswer.TypePTR {
			rrs[i].TTL = low[rrs[i].Owner]
		}
	}
}
