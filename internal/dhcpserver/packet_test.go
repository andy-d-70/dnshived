// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"bytes"
	"errors"
	"testing"
)

func rawRequest(opts []byte) []byte {
	b := make([]byte, minPacket)
	b[0], b[1], b[2] = opBootRequest, 1, 6
	copy(b[28:34], []byte{0xaa, 0xbb, 0xcc, 0, 0, 1})
	copy(b[headerLen:], magicCookie[:])
	return append(b, opts...)
}

func TestDecode(t *testing.T) {
	long := bytes.Repeat([]byte{'x'}, 300)
	tests := []struct {
		name    string
		in      []byte
		wantErr error
		check   func(t *testing.T, p *Packet)
	}{
		{name: "message type and end", in: rawRequest([]byte{53, 1, 1, 255}), check: func(t *testing.T, p *Packet) {
			if p.MessageType() != Discover {
				t.Fatalf("type %d", p.MessageType())
			}
		}},
		{name: "pad bytes are skipped", in: rawRequest([]byte{0, 0, 53, 1, 3, 0, 255}), check: func(t *testing.T, p *Packet) {
			if p.MessageType() != Request {
				t.Fatalf("type %d", p.MessageType())
			}
		}},
		{name: "repeated code is joined (RFC 3396)", in: rawRequest(append(append([]byte{12, 255}, long[:255]...), append([]byte{12, 45}, long[255:]...)...)), check: func(t *testing.T, p *Packet) {
			if !bytes.Equal(p.Options[optHostname], long) {
				t.Fatalf("joined value has %d bytes", len(p.Options[optHostname]))
			}
		}},
		{name: "too short", in: make([]byte, minPacket-1), wantErr: ErrShort},
		{name: "too long", in: make([]byte, maxPacket+1), wantErr: ErrTooLong},
		{name: "bad cookie", in: func() []byte { b := rawRequest(nil); b[headerLen] = 0; return b }(), wantErr: ErrCookie},
		{name: "length past the end", in: rawRequest([]byte{12, 10, 'a'}), wantErr: ErrOption},
		{name: "code without length", in: rawRequest([]byte{12}), wantErr: ErrOption},
		{name: "hlen above 16", in: func() []byte { b := rawRequest(nil); b[2] = 17; return b }(), wantErr: ErrHeader},
		{name: "bad overload value", in: rawRequest([]byte{52, 1, 9, 255}), wantErr: ErrOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Decode(tt.in)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, p)
		})
	}
}

func TestDecode_Overload(t *testing.T) {
	b := rawRequest([]byte{53, 1, 1, 52, 1, overloadBoth, 255})
	copy(b[108:], []byte{12, 3, 'p', 'c', '1', 255})
	copy(b[44:], []byte{15, 3, 'l', 'a', 'n', 255})
	p, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Options[optHostname]) != "pc1" || string(p.Options[optDomainName]) != "lan" {
		t.Fatalf("options from file/sname not read: %q %q", p.Options[optHostname], p.Options[optDomainName])
	}
	if _, ok := p.Options[optOverload]; ok {
		t.Fatal("overload option kept")
	}
	if p.File != [128]byte{} || p.SName != [64]byte{} {
		t.Fatal("overloaded fields must not be kept as names")
	}
}

func TestPacket_ClientKey(t *testing.T) {
	p, err := Decode(rawRequest([]byte{255}))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := p.ClientKey(), string([]byte{1, 0xaa, 0xbb, 0xcc, 0, 0, 1}); got != want {
		t.Fatalf("key from chaddr = %x, want %x", got, want)
	}
	p.Options[optClientID] = []byte{1, 2, 3}
	if p.ClientKey() != string([]byte{1, 2, 3}) {
		t.Fatal("option 61 must win over chaddr")
	}
}

func TestPacket_maxReply(t *testing.T) {
	tests := []struct {
		name string
		opt  []byte
		want int
	}{
		{name: "absent", want: minMaxSize - ipUDPLen},
		{name: "below 576", opt: []byte{0x01, 0x00}, want: minMaxSize - ipUDPLen},
		{name: "1000", opt: []byte{0x03, 0xe8}, want: 1000 - ipUDPLen},
		{name: "above 1500", opt: []byte{0xff, 0xff}, want: maxReplyLen - ipUDPLen},
		{name: "malformed", opt: []byte{1}, want: minMaxSize - ipUDPLen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Packet{Options: map[uint8][]byte{}}
			if tt.opt != nil {
				p.Options[optMaxSize] = tt.opt
			}
			if got := p.maxReply(); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEncode(t *testing.T) {
	big := bytes.Repeat([]byte{7}, 600)
	p := &Packet{Op: opBootReply, HType: 1, HLen: 6, XID: 0x01020304, Options: map[uint8][]byte{
		optRelayAgent: {1, 2, 'a', 'b'}, optSubnetMask: {255, 255, 255, 0}, optMessageType: {byte(Ack)}, 200: big,
	}}
	b, err := Encode(p, maxReplyLen)
	if err != nil {
		t.Fatal(err)
	}
	if b[minPacket] != optMessageType {
		t.Fatalf("first option is %d, want 53", b[minPacket])
	}
	q, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(q.Options[200], big) || q.XID != p.XID {
		t.Fatal("round trip lost data")
	}
	end := bytes.LastIndexByte(bytes.TrimRight(b, "\x00"), optEnd)
	if b[end-6] != optRelayAgent {
		t.Fatal("option 82 must be the last option")
	}
	small := &Packet{Op: opBootReply, Options: map[uint8][]byte{optMessageType: {byte(Ack)}}}
	if b, _ := Encode(small, maxReplyLen); len(b) != bootpMinLen {
		t.Fatalf("short reply is %d bytes, want the BOOTP minimum %d", len(b), bootpMinLen)
	}
	if _, err := Encode(p, 400); !errors.Is(err, ErrReplySize) {
		t.Fatalf("oversized reply: err = %v", err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(rawRequest([]byte{53, 1, 1, 255}))
	f.Add(rawRequest([]byte{52, 1, 3, 12, 2, 'a', 'b', 255}))
	f.Add(rawRequest([]byte{12, 255}))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Decode(b)
		if err != nil {
			return
		}
		out, err := Encode(p, maxPacket)
		if err != nil {
			return
		}
		q, err := Decode(out)
		if err != nil {
			t.Fatalf("re-decode of our own encoding failed: %v", err)
		}
		for code, v := range p.Options {
			if code == optPad || code == optEnd {
				continue
			}
			if !bytes.Equal(q.Options[code], v) {
				t.Fatalf("option %d changed in the round trip", code)
			}
		}
	})
}
