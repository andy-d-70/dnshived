// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

var probeMAC = [6]byte{2, 0, 0, 0, 0, 1}

func TestArpProbeFrame(t *testing.T) {
	b := arpProbeFrame(probeMAC, [4]byte{10, 0, 10, 100})
	if len(b) != arpLen || binary.BigEndian.Uint16(b[6:8]) != 1 {
		t.Fatal("must be an ARP request")
	}
	if [4]byte(b[14:18]) != [4]byte{} {
		t.Fatal("an RFC 5227 probe has sender address 0.0.0.0")
	}
	if [4]byte(b[24:28]) != [4]byte{10, 0, 10, 100} || [6]byte(b[8:14]) != probeMAC {
		t.Fatal("target address or sender MAC wrong")
	}
}

func TestArpClaims(t *testing.T) {
	ip := [4]byte{10, 0, 10, 100}
	other := [6]byte{2, 0, 0, 0, 0, 9}
	frame := func(oper uint16, sha [6]byte, spa, tpa [4]byte) []byte {
		b := arpProbeFrame(sha, tpa)
		binary.BigEndian.PutUint16(b[6:8], oper)
		copy(b[14:18], spa[:])
		return b
	}
	tests := []struct {
		name string
		in   []byte
		want bool
	}{
		{name: "reply from the address", in: frame(2, other, ip, [4]byte{}), want: true},
		{name: "request sent by the address", in: frame(1, other, ip, [4]byte{10, 0, 10, 1}), want: true},
		{name: "another host probing the same address", in: frame(1, other, [4]byte{}, ip), want: true},
		{name: "our own probe echoed", in: frame(1, probeMAC, [4]byte{}, ip), want: false},
		{name: "unrelated address", in: frame(2, other, [4]byte{10, 0, 10, 5}, [4]byte{}), want: false},
		{name: "short", in: []byte{0, 1}, want: false},
		{name: "not IPv4 over Ethernet", in: func() []byte { b := frame(2, other, ip, [4]byte{}); b[5] = 16; return b }(), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := arpClaims(tt.in, probeMAC, ip); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIcmpEcho(t *testing.T) {
	b := icmpEcho(0x1234, 7)
	if icmpChecksum(b) != 0 {
		t.Fatal("a packet with its checksum must sum to zero")
	}
	reply := append([]byte(nil), b...)
	reply[0] = icmpEchoReply
	if !isEchoReply(reply, 0x1234, 7) || isEchoReply(reply, 0x1234, 8) || isEchoReply(b, 0x1234, 7) || isEchoReply(reply[:4], 0x1234, 7) {
		t.Fatal("echo reply matching is wrong")
	}
	if icmpChecksum([]byte{0xff}) != ^uint16(0xff00) {
		t.Fatal("odd length is padded with a zero byte")
	}
}

func TestNetProber_UnknownMethod(t *testing.T) {
	if _, err := (NetProber{}).Probe(context.Background(), "smoke", "", [4]byte{}); err == nil {
		t.Fatal("an unknown method must be an error")
	}
}

func TestScope_validateProbe(t *testing.T) {
	base := func() Scope {
		return Scope{Name: "s", Subnet: netip.MustParsePrefix("10.1.0.0/24"),
			RangeStart: netip.MustParseAddr("10.1.0.10"), RangeEnd: netip.MustParseAddr("10.1.0.20"),
			ServerID: netip.MustParseAddr("10.1.0.1")}
	}
	tests := []struct {
		name   string
		mutate func(s *Scope)
		ok     bool
	}{
		{name: "automatic", mutate: func(*Scope) {}, ok: true},
		{name: "icmp without interface", mutate: func(s *Scope) { s.Probe = ProbeICMP }, ok: true},
		{name: "arp needs an interface", mutate: func(s *Scope) { s.Probe = ProbeARP }},
		{name: "arp with interface", mutate: func(s *Scope) { s.Probe, s.Interface = ProbeARP, "eth1" }, ok: true},
		{name: "unknown method", mutate: func(s *Scope) { s.Probe = "ping" }},
		{name: "exempt MAC and client id", mutate: func(s *Scope) { s.ProbeExempt = []string{"AA:BB:CC:DD:EE:FF", "01aabb"} }, ok: true},
		{name: "exempt garbage", mutate: func(s *Scope) { s.ProbeExempt = []string{"not-a-key"} }},
		{name: "reservation probe unknown", mutate: func(s *Scope) {
			s.Reservations = []Reservation{{MAC: "aa:bb:cc:dd:ee:ff", IP: netip.MustParseAddr("10.1.0.5"), Probe: "x"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Scopes: []Scope{base()}}
			tt.mutate(&c.Scopes[0])
			err := c.Validate()
			if tt.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrConfig) {
				t.Fatalf("err = %v, want ErrConfig", err)
			}
			if tt.ok {
				if err := c.Validate(); err != nil {
					t.Fatalf("a second Validate must accept the same config: %v", err)
				}
			}
		})
	}
}

func TestNetProber_ICMPLoopback(t *testing.T) {
	inUse, err := (NetProber{}).Probe(context.Background(), ProbeICMP, "", [4]byte{127, 0, 0, 1})
	if err != nil {
		t.Skipf("raw ICMP socket not available here (needs CAP_NET_RAW): %v", err)
	}
	if !inUse {
		t.Fatal("127.0.0.1 answers ping and must count as in use")
	}
}

func TestNetProber_ARPNoInterface(t *testing.T) {
	if _, err := (NetProber{}).Probe(context.Background(), ProbeARP, "does-not-exist0", [4]byte{10, 0, 0, 1}); err == nil {
		t.Fatal("a missing interface is an error, never a silent 'free'")
	}
}
