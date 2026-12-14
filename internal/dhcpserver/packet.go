// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package dhcpserver is a DHCPv4 server: packet codec, lease decisions and a durable lease journal.
package dhcpserver

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

const (
	opBootRequest = 1
	opBootReply   = 2

	headerLen   = 236
	cookieLen   = 4
	minPacket   = headerLen + cookieLen
	maxPacket   = 4096
	bootpMinLen = 300
	minMaxSize  = 576
	maxReplyLen = 1500
	ipUDPLen    = 28 // IP and UDP headers, which option 57 and the 576 of RFC 2131 2 count

	flagBroadcast = 0x8000
)

var magicCookie = [cookieLen]byte{99, 130, 83, 99}

// MessageType is option 53.
type MessageType uint8

const (
	Discover MessageType = 1
	Offer    MessageType = 2
	Request  MessageType = 3
	Decline  MessageType = 4
	Ack      MessageType = 5
	Nak      MessageType = 6
	Release  MessageType = 7
	Inform   MessageType = 8
)

const (
	optPad          = 0
	optSubnetMask   = 1
	optRouter       = 3
	optBroadcast    = 28
	optDNS          = 6
	optHostname     = 12
	optDomainName   = 15
	optRequestedIP  = 50
	optLeaseTime    = 51
	optOverload     = 52
	optMessageType  = 53
	optServerID     = 54
	optParamList    = 55
	optVendorClass  = 60
	optMessage      = 56
	optMaxSize      = 57
	optRenewalTime  = 58
	optRebindTime   = 59
	optClientID     = 61
	optRelayAgent   = 82
	optEnd          = 255
	overloadFile    = 1
	overloadSName   = 2
	overloadBoth    = 3
	maxOptionLength = 255
)

var (
	ErrShort     = errors.New("dhcp: packet too short")
	ErrTooLong   = errors.New("dhcp: packet too long")
	ErrCookie    = errors.New("dhcp: bad magic cookie")
	ErrOption    = errors.New("dhcp: malformed option")
	ErrHeader    = errors.New("dhcp: malformed header")
	ErrReplySize = errors.New("dhcp: reply does not fit the size limit")
)

// Packet is one BOOTP/DHCP message. Options holds every option value, repeated codes already joined (RFC 3396).
type Packet struct {
	Op      uint8
	HType   uint8
	HLen    uint8
	Hops    uint8
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  [4]byte
	YIAddr  [4]byte
	SIAddr  [4]byte
	GIAddr  [4]byte
	CHAddr  [16]byte
	SName   [64]byte
	File    [128]byte
	Options map[uint8][]byte
	// order lists options to write in this order, after the others (RFC 2132 9.8).
	order []uint8
}

// Decode parses b; it never panics on malformed input and copies everything it keeps.
func Decode(b []byte) (*Packet, error) {
	if len(b) < minPacket {
		return nil, ErrShort
	}
	if len(b) > maxPacket {
		return nil, ErrTooLong
	}
	p := &Packet{
		Op:      b[0],
		HType:   b[1],
		HLen:    b[2],
		Hops:    b[3],
		XID:     binary.BigEndian.Uint32(b[4:8]),
		Secs:    binary.BigEndian.Uint16(b[8:10]),
		Flags:   binary.BigEndian.Uint16(b[10:12]),
		Options: make(map[uint8][]byte),
	}
	if p.HLen > 16 {
		return nil, fmt.Errorf("%w: hlen %d", ErrHeader, p.HLen)
	}
	copy(p.CIAddr[:], b[12:16])
	copy(p.YIAddr[:], b[16:20])
	copy(p.SIAddr[:], b[20:24])
	copy(p.GIAddr[:], b[24:28])
	copy(p.CHAddr[:], b[28:44])
	copy(p.SName[:], b[44:108])
	copy(p.File[:], b[108:236])
	if [cookieLen]byte(b[headerLen:minPacket]) != magicCookie {
		return nil, ErrCookie
	}
	if err := parseOptions(b[minPacket:], p.Options); err != nil {
		return nil, err
	}
	if ov, ok := p.Options[optOverload]; ok {
		if len(ov) != 1 || ov[0] < overloadFile || ov[0] > overloadBoth {
			return nil, fmt.Errorf("%w: overload", ErrOption)
		}
		delete(p.Options, optOverload)
		if ov[0]&overloadFile != 0 {
			if err := parseOptions(p.File[:], p.Options); err != nil {
				return nil, err
			}
			p.File = [128]byte{}
		}
		if ov[0]&overloadSName != 0 {
			if err := parseOptions(p.SName[:], p.Options); err != nil {
				return nil, err
			}
			p.SName = [64]byte{}
		}
		// Overload named again inside those fields is not followed, and not kept.
		delete(p.Options, optOverload)
	}
	return p, nil
}

func parseOptions(b []byte, into map[uint8][]byte) error {
	for i := 0; i < len(b); {
		code := b[i]
		switch code {
		case optPad:
			i++
			continue
		case optEnd:
			return nil
		}
		if i+1 >= len(b) {
			return fmt.Errorf("%w: option %d has no length", ErrOption, code)
		}
		n := int(b[i+1])
		start := i + 2
		if start+n > len(b) {
			return fmt.Errorf("%w: option %d length %d past the end", ErrOption, code, n)
		}
		into[code] = append(into[code], b[start:start+n]...)
		i = start + n
	}
	return nil
}

// MessageType returns option 53, or 0 when it is missing or malformed.
func (p *Packet) MessageType() MessageType {
	v := p.Options[optMessageType]
	if len(v) != 1 {
		return 0
	}
	return MessageType(v[0])
}

// HWAddr returns the client hardware address (chaddr cut to hlen).
func (p *Packet) HWAddr() []byte { return p.CHAddr[:p.HLen] }

// ClientKey identifies the client: option 61 if present, else hardware type plus chaddr (RFC 2131 4.2).
func (p *Packet) ClientKey() string {
	if id := p.Options[optClientID]; len(id) > 0 {
		return boundedKey(id)
	}
	return string(append([]byte{p.HType}, p.HWAddr()...))
}

func (p *Packet) addrOption(code uint8) (netip.Addr, bool) {
	v := p.Options[code]
	if len(v) != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(v)), true
}

func (p *Packet) setOption(code uint8, v []byte) { p.Options[code] = v }

// maxReply is the largest message the client accepts: option 57 is the size of the IP datagram (RFC 2132 9.10),
// bounded to [576, 1500], less the headers.
func (p *Packet) maxReply() int {
	v := p.Options[optMaxSize]
	if len(v) != 2 {
		return minMaxSize - ipUDPLen
	}
	n := int(binary.BigEndian.Uint16(v))
	return min(max(n, minMaxSize), maxReplyLen) - ipUDPLen
}

// Encode writes p with option 53 first and option 82 last; values over 255 bytes are split (RFC 3396).
func Encode(p *Packet, limit int) ([]byte, error) {
	b := make([]byte, minPacket, maxReplyLen)
	b[0], b[1], b[2], b[3] = p.Op, p.HType, p.HLen, p.Hops
	binary.BigEndian.PutUint32(b[4:8], p.XID)
	binary.BigEndian.PutUint16(b[8:10], p.Secs)
	binary.BigEndian.PutUint16(b[10:12], p.Flags)
	copy(b[12:16], p.CIAddr[:])
	copy(b[16:20], p.YIAddr[:])
	copy(b[20:24], p.SIAddr[:])
	copy(b[24:28], p.GIAddr[:])
	copy(b[28:44], p.CHAddr[:])
	copy(b[44:108], p.SName[:])
	copy(b[108:236], p.File[:])
	copy(b[headerLen:], magicCookie[:])
	for _, code := range p.writeOrder() {
		b = appendOption(b, code, p.Options[code])
	}
	b = append(b, optEnd)
	for len(b) < bootpMinLen {
		b = append(b, optPad)
	}
	if len(b) > limit {
		return nil, fmt.Errorf("%w: %d > %d bytes", ErrReplySize, len(b), limit)
	}
	return b, nil
}

func optionOrder(opts map[uint8][]byte) []uint8 {
	codes := make([]uint8, 0, len(opts))
	for c := range opts {
		if c != optMessageType && c != optRelayAgent && c != optPad && c != optEnd {
			codes = append(codes, c)
		}
	}
	slices.Sort(codes)
	if _, ok := opts[optMessageType]; ok {
		codes = append([]uint8{optMessageType}, codes...)
	}
	if _, ok := opts[optRelayAgent]; ok {
		codes = append(codes, optRelayAgent)
	}
	return codes
}

// writeOrder is optionOrder with the options of p.order moved behind the others, in that order. The subnet mask
// stays in front of them, so that it precedes the router option (RFC 2132 3.3).
func (p *Packet) writeOrder() []uint8 {
	codes := optionOrder(p.Options)
	if len(p.order) == 0 {
		return codes
	}
	var asked []uint8
	for _, c := range p.order {
		if _, ok := p.Options[c]; ok && c != optSubnetMask && c != optRelayAgent && c != optMessageType {
			asked = append(asked, c)
		}
	}
	codes = slices.DeleteFunc(codes, func(c uint8) bool { return slices.Contains(asked, c) })
	at := len(codes)
	if at > 0 && codes[at-1] == optRelayAgent {
		at--
	}
	return slices.Insert(codes, at, asked...)
}

func appendOption(b []byte, code uint8, v []byte) []byte {
	if len(v) == 0 {
		return append(b, code, 0)
	}
	for len(v) > 0 {
		n := min(len(v), maxOptionLength)
		b = append(b, code, byte(n))
		b = append(b, v[:n]...)
		v = v[n:]
	}
	return b
}
