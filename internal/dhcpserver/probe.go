// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Probe methods of a scope or reservation.
const (
	ProbeAuto = ""
	ProbeOff  = "off"
	ProbeARP  = "arp"
	ProbeICMP = "icmp"
)

const (
	DefaultProbeTimeout = 500 * time.Millisecond
	etherTypeARP        = 0x0806
	arpLen              = 28
	recvSlice           = 50 * time.Millisecond
	icmpEchoRequest     = 8
	icmpEchoReply       = 0
)

// ProbeRequest asks the server to check whether an address answers before it is offered.
type ProbeRequest struct {
	Scope  string
	IP     [4]byte
	Iface  string
	Method string
}

// Prober checks whether ip answers on the network. inUse is true only on a positive answer; an error means
// the check could not be made.
type Prober interface {
	Probe(ctx context.Context, method, iface string, ip [4]byte) (inUse bool, err error)
}

// NetProber probes with ARP (AF_PACKET, RFC 5227 probe with sender 0.0.0.0) or ICMP echo; both need CAP_NET_RAW.
type NetProber struct {
	Timeout time.Duration
}

func (p NetProber) Probe(ctx context.Context, method, iface string, ip [4]byte) (bool, error) {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch method {
	case ProbeARP:
		return arpProbe(ctx, iface, ip)
	case ProbeICMP:
		return icmpProbe(ctx, ip)
	default:
		return false, fmt.Errorf("unknown probe method %q", method)
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func arpProbe(ctx context.Context, iface string, ip [4]byte) (bool, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return false, err
	}
	if len(ifi.HardwareAddr) != 6 {
		return false, fmt.Errorf("interface %s has no Ethernet address", iface)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(etherTypeARP)))
	if err != nil {
		return false, fmt.Errorf("arp socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(etherTypeARP), Ifindex: ifi.Index}); err != nil {
		return false, fmt.Errorf("arp bind: %w", err)
	}
	tv := syscall.NsecToTimeval(recvSlice.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return false, err
	}
	var mac [6]byte
	copy(mac[:], ifi.HardwareAddr)
	dst := &syscall.SockaddrLinklayer{Protocol: htons(etherTypeARP), Ifindex: ifi.Index, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	if err := syscall.Sendto(fd, arpProbeFrame(mac, ip), 0, dst); err != nil {
		return false, fmt.Errorf("arp send: %w", err)
	}
	buf := make([]byte, 128)
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return false, fmt.Errorf("arp receive: %w", err)
		}
		if arpClaims(buf[:n], mac, ip) {
			return true, nil
		}
	}
	return false, nil
}

// arpProbeFrame is an ARP request for ip with sender address 0.0.0.0 (RFC 5227 2.1.1).
func arpProbeFrame(mac [6]byte, ip [4]byte) []byte {
	b := make([]byte, arpLen)
	binary.BigEndian.PutUint16(b[0:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 0x0800)
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:8], 1)
	copy(b[8:14], mac[:])
	copy(b[24:28], ip[:])
	return b
}

// arpClaims reports whether an ARP packet from another host uses ip as its sender address, or is another
// host's probe for the same address (RFC 5227 2.1.1).
func arpClaims(b []byte, own [6]byte, ip [4]byte) bool {
	if len(b) < arpLen || binary.BigEndian.Uint16(b[0:2]) != 1 || binary.BigEndian.Uint16(b[2:4]) != 0x0800 || b[4] != 6 || b[5] != 4 {
		return false
	}
	if bytes.Equal(b[8:14], own[:]) {
		return false
	}
	sender, target := [4]byte(b[14:18]), [4]byte(b[24:28])
	return sender == ip || (sender == [4]byte{} && target == ip && binary.BigEndian.Uint16(b[6:8]) == 1)
}

func icmpProbe(ctx context.Context, ip [4]byte) (bool, error) {
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return false, fmt.Errorf("icmp socket: %w", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return false, err
		}
	}
	id, seq := uint16(time.Now().UnixNano()), uint16(1)
	dst := &net.IPAddr{IP: net.IPv4(ip[0], ip[1], ip[2], ip[3])}
	if _, err := conn.WriteTo(icmpEcho(id, seq), dst); err != nil {
		return false, fmt.Errorf("icmp send: %w", err)
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return false, nil
			}
			return false, fmt.Errorf("icmp receive: %w", err)
		}
		if a, ok := from.(*net.IPAddr); ok && a.IP.Equal(dst.IP) && isEchoReply(buf[:n], id, seq) {
			return true, nil
		}
	}
}

func icmpEcho(id, seq uint16) []byte {
	b := make([]byte, 16)
	b[0] = icmpEchoRequest
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:], "dnshived")
	binary.BigEndian.PutUint16(b[2:4], icmpChecksum(b))
	return b
}

func isEchoReply(b []byte, id, seq uint16) bool {
	return len(b) >= 8 && b[0] == icmpEchoReply && b[1] == 0 &&
		binary.BigEndian.Uint16(b[4:6]) == id && binary.BigEndian.Uint16(b[6:8]) == seq
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
