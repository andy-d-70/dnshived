// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync/atomic"
)

var rebindBlockedTotal atomic.Uint64

// rebindBlocked says whether a resolver's answer for qname (lower case) must not reach the client: it points into a
// private network and nobody said that this name may.
func rebindBlocked(c *Config, resp []byte, qname string) bool {
	if !c.RebindProtection {
		return false
	}
	name := strings.TrimSuffix(qname, ".")
	routes := activeRoutes.Load()
	for d := name; d != ""; _, d, _ = strings.Cut(d, ".") {
		// a domain with a server of its own is expected to answer with inside addresses
		if routes != nil {
			if _, ok := routes.domains[d]; ok {
				return false
			}
		}
		for _, a := range c.RebindAllow {
			if strings.EqualFold(d, a) {
				return false
			}
		}
	}
	if !hasPrivateAnswer(resp) {
		return false
	}
	rebindBlockedTotal.Add(1)
	logThrottled("rebind", "[REBIND] dropped the resolver's answer for %q: it points into a private network (allow the domain in the DNS settings if it should)", name)
	return true
}

// wireNameEnd is the offset behind the name at off, without following a compression pointer.
func wireNameEnd(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		switch n := int(msg[off]); {
		case n == 0:
			return off + 1, true
		case n&0xC0 == 0xC0:
			return off + 2, off+2 <= len(msg)
		case n > 63:
			return 0, false
		default:
			off += 1 + n
		}
	}
	return 0, false
}

func hasPrivateAnswer(msg []byte) bool {
	if len(msg) < 12 {
		return false
	}
	off, ok := 12, true
	for range binary.BigEndian.Uint16(msg[4:6]) {
		if off, ok = wireNameEnd(msg, off); !ok {
			return false
		}
		off += 4
	}
	for range binary.BigEndian.Uint16(msg[6:8]) {
		if off, ok = wireNameEnd(msg, off); !ok || off+10 > len(msg) {
			return false
		}
		typ, size := binary.BigEndian.Uint16(msg[off:]), int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+size > len(msg) {
			return false
		}
		if typ == 1 && size == 4 || typ == 28 && size == 16 {
			a, _ := netip.AddrFromSlice(msg[off : off+size])
			if a = a.Unmap(); a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
				return true
			}
		}
		off += size
	}
	return false
}
