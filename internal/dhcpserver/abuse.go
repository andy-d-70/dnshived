// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"crypto/sha256"
	"time"
)

// What one device may take from a scope. A device is its hardware address, which a switch can check; the client
// identifier is whatever the client says.
const (
	// maxPerDevice is well above what boot stages with identifiers of their own need.
	maxPerDevice = 16
	// declinesPerHold addresses a device declines are held back for the full period, further ones only briefly, so
	// that a real conflict is avoided and a device declining everything cannot block the pool.
	declinesPerHold    = 3
	excessDeclineHold  = 10 * time.Second
	maxDeclineCounters = 4096
	// Searching a large pool that has nothing free costs milliseconds, once per request.
	fullPoolRecheck = time.Second
)

type declineCount struct {
	n     int
	since int64
}

// overCap reports whether a client that holds nothing yet must not get another address for its device.
func (sc *scope) overCap(p *Packet, key string, ms int64) bool {
	if sc.reservationFor(p) != nil {
		return false
	}
	if ip, ok := sc.byClient[key]; ok {
		if l := sc.leases[ip]; l != nil && l.ClientKey == key && held(l, ms) {
			return false
		}
	}
	return sc.heldByDevice(string(p.HWAddr()), ms) >= maxPerDevice
}

// heldByDevice counts the device's running leases and drops the addresses that stopped being its own from the index.
func (sc *scope) heldByDevice(hw string, ms int64) int {
	all := sc.byHW[hw]
	keep := all[:0]
	n := 0
	for _, ip := range all {
		l := sc.leases[ip]
		if l == nil || string(l.HWAddr) != hw || !held(l, ms) {
			continue
		}
		keep = append(keep, ip)
		n++
	}
	if len(keep) == 0 {
		delete(sc.byHW, hw)
	} else {
		sc.byHW[hw] = keep
	}
	return n
}

func (sc *scope) indexDevice(ip uint32, l *Lease) {
	hw := string(l.HWAddr)
	for _, have := range sc.byHW[hw] {
		if have == ip {
			return
		}
	}
	sc.byHW[hw] = append(sc.byHW[hw], ip)
}

// countDecline is how many addresses the device has declined within the running period, this one included.
func (sc *scope) countDecline(hw string, ms int64, period time.Duration) int {
	c, ok := sc.declines[hw]
	if !ok || ms-c.since >= period.Milliseconds() {
		if len(sc.declines) >= maxDeclineCounters {
			clear(sc.declines)
		}
		c = declineCount{since: ms}
	}
	c.n++
	sc.declines[hw] = c
	return c.n
}

// boundedKey keeps a client identifier within what a lease row can hold; a longer one stands in as its hash.
func boundedKey(id []byte) string {
	if len(id) <= maxClientKey {
		return string(id)
	}
	sum := sha256.Sum256(id)
	return "\x00long\x00" + string(sum[:])
}
