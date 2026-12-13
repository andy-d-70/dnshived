// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"bytes"
	"testing"
	"time"
)

// takeLease runs the four messages for mac with a client identifier and returns the address, or nil.
func takeLease(t *testing.T, e *Engine, mac [6]byte, id []byte) []byte {
	t.Helper()
	opts := map[uint8][]byte{optMaxSize: {0x05, 0xdc}}
	if id != nil {
		opts[optClientID] = id
	}
	d := e.Handle(req(Discover, mac, opts), office)
	if d.Reply == nil {
		return nil
	}
	o := decodeReply(t, d)
	r := map[uint8][]byte{optServerID: serverID, optRequestedIP: o.YIAddr[:]}
	for c, v := range opts {
		r[c] = v
	}
	res := e.Handle(req(Request, mac, r), office)
	if res.Type != Ack {
		return nil
	}
	return bytes.Clone(o.YIAddr[:])
}

func TestDeviceLimit(t *testing.T) {
	e, clk := newTestEngine(t, func(c *Config) {
		c.Scopes[0].RangeStart, c.Scopes[0].RangeEnd = c.Scopes[0].Subnet.Addr().Next().Next(), c.Scopes[0].Subnet.Addr().Next().Next()
		for range 60 {
			c.Scopes[0].RangeEnd = c.Scopes[0].RangeEnd.Next()
		}
	})
	got := 0
	var first []byte
	for i := range maxPerDevice + 10 {
		if ip := takeLease(t, e, macA, []byte{0, byte(i)}); ip != nil {
			got++
			if first == nil {
				first = []byte{0, byte(i)}
			}
		}
	}
	if got != maxPerDevice {
		t.Fatalf("one device got %d addresses, want %d", got, maxPerDevice)
	}
	if takeLease(t, e, macA, first) == nil {
		t.Error("a client that holds one must keep it")
	}
	if takeLease(t, e, macB, []byte{0, 1}) == nil {
		t.Error("another device must be served")
	}
	clk.t = clk.t.Add(8 * 24 * time.Hour)
	if takeLease(t, e, macA, []byte{9, 9}) == nil {
		t.Error("expired leases must not count")
	}
}

func TestDecliningEverythingDoesNotBlockThePool(t *testing.T) {
	e, clk := newTestEngine(t, nil)
	blocked := func() int {
		n := 0
		for _, l := range e.byName["office"].leases {
			if l.State == StateDeclined && l.Expiry > clk.t.UnixMilli() {
				n++
			}
		}
		return n
	}
	for range 50 {
		ip := takeLease(t, e, macA, nil)
		if ip == nil {
			t.Fatal("the pool is blocked")
		}
		e.Handle(req(Decline, macA, map[uint8][]byte{optServerID: serverID, optRequestedIP: ip}), office)
		clk.t = clk.t.Add(2 * time.Second)
	}
	if n := blocked(); n > declinesPerHold+int(excessDeclineHold/(2*time.Second)) {
		t.Errorf("%d addresses blocked", n)
	}
}

func TestOversizedClientIDStaysReadable(t *testing.T) {
	e, _ := newTestEngine(t, nil)
	id := bytes.Repeat([]byte("k"), 400)
	opts := map[uint8][]byte{optClientID: id, optMaxSize: {0x05, 0xdc}}
	d := decodeReply(t, e.Handle(req(Discover, macA, opts), office))
	opts[optServerID], opts[optRequestedIP] = serverID, d.YIAddr[:]
	res := e.Handle(req(Request, macA, opts), office)
	if res.Type != Ack || len(res.Ops) == 0 {
		t.Fatalf("no lease: %s", res.Reason)
	}
	for _, op := range res.Ops {
		if _, err := DecodeLease(op.Body); err != nil {
			t.Fatalf("stored row cannot be read: %v", err)
		}
	}
}

func TestHistoryRowsAreBounded(t *testing.T) {
	ids := map[[16]byte]bool{}
	for i := range 100_000 {
		ids[historyRowID(&Lease{Scope: "office", IP: [4]byte{10, 0, 10, 100}, ClientKey: "c", Start: int64(i), Ended: int64(i) * 3_600_000})] = true
	}
	if len(ids) != historyDays {
		t.Errorf("%d history rows for one address", len(ids))
	}
}

func TestFullPoolIsSearchedAgainAfterARelease(t *testing.T) {
	e, clk := newTestEngine(t, nil)
	var last []byte
	var mac [6]byte
	for i := range 64 {
		mac = [6]byte{2, 0, 0, 0, 1, byte(i)}
		ip := takeLease(t, e, mac, nil)
		if ip == nil {
			mac[5]--
			break
		}
		last = ip
	}
	if takeLease(t, e, macB, nil) != nil {
		t.Fatal("the pool is not full")
	}
	release := req(Release, mac, map[uint8][]byte{optServerID: serverID})
	copy(release.CIAddr[:], last)
	e.Handle(release, office)
	clk.t = clk.t.Add(time.Millisecond)
	if takeLease(t, e, macB, nil) == nil {
		t.Error("the released address was not found at once")
	}
}
