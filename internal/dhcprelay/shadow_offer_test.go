// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
)

// The central server picks other free addresses than the shadow would. The shadow must follow the central
// server's offers too, or its own offers block the addresses the central server hands out (found on the lab:
// "central ACK, own NAK" while clients took the offered address).
func TestShadow_FollowsTheCentralServersOffers(t *testing.T) {
	r, _, ci := newShadowRelay(t)
	s := *localScope()
	s.Name = "office"
	s.RangeStart = netip.MustParseAddr("192.168.10.105")
	c, err := dhcpserver.NewEngine(&dhcpserver.Config{Scopes: []dhcpserver.Scope{s}}, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	pkt := func(mac byte, mt dhcpserver.MessageType, opts map[uint8][]byte) []byte {
		p := &dhcpserver.Packet{Op: 1, HType: 1, HLen: 6, XID: uint32(mac)<<8 | uint32(mt), Options: map[uint8][]byte{53: {byte(mt)}, 55: {1, 3}}}
		copy(p.CHAddr[:], []byte{2, 0, 0, 0, 0, mac})
		for k, v := range opts {
			p.Options[k] = v
		}
		b, _ := dhcpserver.Encode(p, 1500)
		return b
	}
	ips := map[byte][4]byte{}
	for m := byte(1); m <= 5; m++ {
		off := exchangeVia(t, r, ci, c, pkt(m, dhcpserver.Discover, nil), nil)
		ack := exchangeVia(t, r, ci, c, pkt(m, dhcpserver.Request, map[uint8][]byte{54: {192, 168, 10, 1}, 50: off.YIAddr[:]}), nil)
		ips[m] = ack.YIAddr
	}
	for round := 0; round < 3; round++ {
		for m := byte(1); m <= 5; m++ {
			ip := ips[m]
			exchangeVia(t, r, ci, c, pkt(m, dhcpserver.Request, map[uint8][]byte{50: ip[:]}), nil)
		}
	}
	snap := ci.shadow.snapshot()
	if snap.Compared != 25 || snap.Matched != 25 || snap.Differences["type"] != 0 {
		t.Fatalf("diverging allocation is information only, never a type difference: %+v", snap)
	}
	sh := r.shadow.Load()
	sh.mu.Lock()
	ip := ips[1]
	p, _ := dhcpserver.Decode(pkt(1, dhcpserver.Request, map[uint8][]byte{50: ip[:]}))
	res := sh.eng.Handle(p, dhcpserver.Inbound{Scope: "office"})
	sh.mu.Unlock()
	if rp, _ := dhcpserver.Decode(res.Reply); rp == nil || rp.MessageType() != dhcpserver.Ack {
		t.Fatalf("the shadow confirms the address the central server leased (%v): %s", net.IP(ip[:]), res.Reason)
	}
}
