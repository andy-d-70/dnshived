// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"bytes"
	"testing"
)

// A reply splits long values (RFC 3396), keeps option 82 last before the end mark (RFC 3046 2.2) and is at least the
// BOOTP size (RFC 1542 2.1).
func TestWireFormOfAReply(t *testing.T) {
	long := bytes.Repeat([]byte{'x'}, 300)
	p := &Packet{Op: opBootReply, HType: 1, HLen: 6, Options: map[uint8][]byte{
		optMessageType: {byte(Ack)}, optRelayAgent: {1, 1, 'a'}, 209: long, optDomainName: []byte("example")}}
	b, err := Encode(p, maxReplyLen)
	if err != nil {
		t.Fatal(err)
	}
	var codes []uint8
	for o := b[headerLen+4:]; len(o) > 1 && o[0] != optEnd; o = o[2+int(o[1]):] {
		codes = append(codes, o[0])
	}
	want := []uint8{optMessageType, optDomainName, 209, 209, optRelayAgent}
	if !bytes.Equal(codes, want) || len(b) < bootpMinLen {
		t.Fatalf("options %v (want %v), %d bytes", codes, want, len(b))
	}
}
