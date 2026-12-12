// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package addrprobe

import (
	"encoding/binary"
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
