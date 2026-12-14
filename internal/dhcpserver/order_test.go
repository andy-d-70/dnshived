// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"slices"
	"testing"
)

func wireCodes(t *testing.T, p *Packet) []byte {
	t.Helper()
	b, err := Encode(p, maxReplyLen)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	for i := minPacket; b[i] != optEnd; i += 2 + int(b[i+1]) {
		got = append(got, b[i])
	}
	return got
}

// RFC 2132 9.8: requested options in the order asked; 3.3: the subnet mask before the router.
func TestEncode_KeepsTheAskedOrder(t *testing.T) {
	v := []byte{192, 0, 2, 1}
	p := &Packet{Op: opBootReply, order: []uint8{15, 6, 3, 1, 42},
		Options: map[uint8][]byte{53: {2}, 54: v, 1: v, 3: v, 6: v, 15: []byte("a"), 51: v, 82: {1, 1, 7}}}
	if got, want := wireCodes(t, p), []byte{53, 1, 51, 54, 15, 6, 3, 82}; !slices.Equal(got, want) {
		t.Errorf("codes %v, want %v", got, want)
	}
}
