// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"encoding/binary"
	"testing"
	"time"
)

func partEngine(t *testing.T, part, parts int) (*Engine, *fakeClock) {
	return newTestEngine(t, func(c *Config) {
		for i := range c.Scopes {
			c.Scopes[i].Part, c.Scopes[i].Parts = part, parts
		}
	})
}

func inPart(t *testing.T, e *Engine, ip [4]byte, part, parts int) bool {
	t.Helper()
	return int((binary.BigEndian.Uint32(ip[:])-e.byName["office"].start)%uint32(parts)) == part
}

func TestPart_NewAddressesStayInTheCoresOwnPart(t *testing.T) {
	for part := range 3 {
		e, _ := partEngine(t, part, 3)
		for i := range 3 { // the sample pool has 11 addresses
			mac := [6]byte{2, 0, 0, 0, byte(part), byte(i)}
			ack, _ := dora(t, e, mac, nil)
			if !inPart(t, e, ack.YIAddr, part, 3) {
				t.Fatalf("part %d got %v", part, ack.YIAddr)
			}
		}
	}
}

func TestPart_LeaseFromAnotherPartIsKeptUntilItExpires(t *testing.T) {
	full, clk := newTestEngine(t, nil)
	var mac [6]byte
	var ack *Packet
	for i := range 20 {
		mac = [6]byte{2, 0, 0, 0, 9, byte(i)}
		if ack, _ = dora(t, full, mac, nil); !inPart(t, full, ack.YIAddr, 0, 3) {
			break
		}
	}
	cfg := testConfig(t)
	for i := range cfg.Scopes {
		cfg.Scopes[i].Part, cfg.Scopes[i].Parts = 0, 3
	}
	var held []Lease
	for _, l := range full.byName["office"].leases {
		held = append(held, *l)
	}
	e, err := NewEngine(cfg, held, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	renew := req(Request, mac, nil)
	renew.CIAddr = ack.YIAddr
	if r := e.Handle(renew, office); decodeReply(t, r).MessageType() != Ack {
		t.Fatalf("unexpired lease outside the part not renewed: %s", r.Reason)
	}
	clk.t = clk.t.Add(1000 * time.Hour)
	if r := e.Handle(renew, office); r.Reply != nil {
		t.Fatalf("expired lease outside the part answered: %s", r.Reason)
	}
}

func TestPart_UnknownAddressOutsideThePartIsLeftAlone(t *testing.T) {
	e, _ := partEngine(t, 0, 3)
	sc := e.byName["office"]
	renew := req(Request, macA, nil)
	binary.BigEndian.PutUint32(renew.CIAddr[:], sc.start+1)
	if r := e.Handle(renew, office); r.Reply != nil {
		t.Fatalf("answered for an address of another core's part: %s", r.Reason)
	}
}
