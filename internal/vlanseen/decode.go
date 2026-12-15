// Package vlanseen listens passively on a trunk interface and reports which VLANs carry traffic, which DHCP servers
// answer on them and which networks the addresses suggest. It never sends anything.
package vlanseen

import (
	"encoding/binary"
	"net/netip"
)

const (
	etherARP  = 0x0806
	etherIPv4 = 0x0800
	etherVLAN = 0x8100
	etherQinQ = 0x88a8
	dhcpMagic = 0x63825363
)

// Offer is what a DHCP server told a client: an OFFER or an ACK.
type Offer struct {
	Server  netip.Addr
	Offered netip.Addr
	Mask    netip.Addr
	Router  netip.Addr
}

// Event is what one frame says about its VLAN.
type Event struct {
	VLAN   int
	Source netip.Addr
	Offer  *Offer
}

// usable is an address that can say something about the network behind it.
func usable(a netip.Addr) bool {
	return a.IsValid() && a.Is4() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]}) }

// Decode reads one Ethernet frame. auxVLAN is the tag the kernel reported out of band (0 when none); a tag left in
// the frame is read too. Frames without a VLAN or of no interest give ok false.
func Decode(frame []byte, auxVLAN int) (ev Event, ok bool) {
	if len(frame) < 14 {
		return ev, false
	}
	vlan, off := auxVLAN, 14
	et := binary.BigEndian.Uint16(frame[12:])
	if et == etherVLAN || et == etherQinQ {
		if len(frame) < 18 {
			return ev, false
		}
		vlan = int(binary.BigEndian.Uint16(frame[14:]) & 0x0fff)
		et, off = binary.BigEndian.Uint16(frame[16:]), 18
	}
	if vlan <= 0 || vlan > 4094 {
		return ev, false
	}
	ev.VLAN = vlan
	switch et {
	case etherARP:
		if len(frame) < off+28 || frame[off+4] != 6 || frame[off+5] != 4 {
			return ev, false
		}
		if a := addr4(frame[off+14:]); usable(a) {
			ev.Source = a
		}
		return ev, true
	case etherIPv4:
		if len(frame) < off+20 {
			return ev, false
		}
		ihl := int(frame[off]&0x0f) * 4
		if frame[off]>>4 != 4 || ihl < 20 || len(frame) < off+ihl+8 || frame[off+9] != 17 {
			return ev, false
		}
		if binary.BigEndian.Uint16(frame[off+6:])&0x1fff != 0 {
			return ev, false
		}
		src := addr4(frame[off+12:])
		udp := off + ihl
		if binary.BigEndian.Uint16(frame[udp:]) != 67 {
			return ev, false
		}
		offer, good := decodeDHCP(frame[udp+8:], src)
		if !good {
			return ev, false
		}
		ev.Offer = &offer
		if usable(src) {
			ev.Source = src
		}
		return ev, true
	}
	return ev, false
}

// decodeDHCP reads a BOOTP reply that is a DHCP OFFER or ACK. srcIP names the server when it gives no identifier.
func decodeDHCP(p []byte, srcIP netip.Addr) (Offer, bool) {
	var o Offer
	if len(p) < 241 || p[0] != 2 || binary.BigEndian.Uint32(p[236:]) != dhcpMagic {
		return o, false
	}
	o.Offered = addr4(p[16:])
	o.Server = srcIP
	kind := byte(0)
	for i := 240; i < len(p); {
		code := p[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(p) {
			break
		}
		n := int(p[i+1])
		if i+2+n > len(p) {
			break
		}
		v := p[i+2 : i+2+n]
		switch {
		case code == 53 && n == 1:
			kind = v[0]
		case code == 54 && n == 4:
			o.Server = addr4(v)
		case code == 1 && n == 4:
			o.Mask = addr4(v)
		case code == 3 && n >= 4 && !o.Router.IsValid():
			o.Router = addr4(v)
		}
		i += 2 + n
	}
	return o, kind == 2 || kind == 5
}
