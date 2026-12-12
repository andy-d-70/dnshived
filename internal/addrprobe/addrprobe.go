// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package addrprobe checks whether an IPv4 address is in use: an ARP probe (RFC 5227, needs CAP_NET_RAW) or an
// ICMP echo (unprivileged datagram socket, or raw). It also holds the protocol of the privileged helper's probe
// socket, so the helper needs nothing else of the DHCP server.
package addrprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// Probe methods.
const (
	MethodARP  = "arp"
	MethodICMP = "icmp"
)

// ErrICMPNotPermitted: the host does not allow unprivileged ICMP sockets for this process (net.ipv4.ping_group_range).
var ErrICMPNotPermitted = errors.New("unprivileged ICMP sockets are not permitted (net.ipv4.ping_group_range)")

const (
	etherTypeARP    = 0x0806
	arpLen          = 28
	recvSlice       = 50 * time.Millisecond
	icmpEchoRequest = 8
	icmpEchoReply   = 0
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// ARP sends one RFC 5227 probe for ip on iface and waits for a claim until ctx ends. Needs CAP_NET_RAW.
func ARP(ctx context.Context, iface string, ip [4]byte) (bool, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return false, err
	}
	return ARPOn(ctx, ifi, ip)
}

// ARPOn is ARP on an interface already looked up.
func ARPOn(ctx context.Context, ifi *net.Interface, ip [4]byte) (bool, error) {
	iface := ifi.Name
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
	var mac [6]byte
	copy(mac[:], ifi.HardwareAddr)
	dst := &syscall.SockaddrLinklayer{Protocol: htons(etherTypeARP), Ifindex: ifi.Index, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	if err := syscall.Sendto(fd, arpProbeFrame(mac, ip), 0, dst); err != nil {
		return false, fmt.Errorf("arp send: %w", err)
	}
	buf := make([]byte, 128)
	for ctx.Err() == nil {
		if err := setRecvTimeout(ctx, fd); err != nil {
			return false, err
		}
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

// setRecvTimeout bounds the next receive by recvSlice and by ctx's deadline, so the wait ends on time.
func setRecvTimeout(ctx context.Context, fd int) error {
	slice := recvSlice
	if dl, ok := ctx.Deadline(); ok {
		slice = min(slice, max(time.Until(dl), time.Millisecond))
	}
	tv := syscall.NsecToTimeval(slice.Nanoseconds())
	return syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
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

// ICMP sends one echo request to ip through an unprivileged datagram socket; the kernel delivers only
// the replies that belong to it. ErrICMPNotPermitted when the host forbids such sockets for this process.
func ICMP(ctx context.Context, ip [4]byte) (bool, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return false, ErrICMPNotPermitted
		}
		return false, fmt.Errorf("icmp socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "icmp")
	conn, err := net.FilePacketConn(f)
	f.Close()
	if err != nil {
		return false, fmt.Errorf("icmp socket: %w", err)
	}
	dst := net.IPv4(ip[0], ip[1], ip[2], ip[3])
	return echo(ctx, conn, &net.UDPAddr{IP: dst}, echoID(), func(from net.Addr, b []byte, _ uint16) bool {
		a, ok := from.(*net.UDPAddr)
		return ok && a.IP.Equal(dst) && len(b) >= 8 && b[0] == icmpEchoReply && b[1] == 0 && binary.BigEndian.Uint16(b[6:8]) == echoSeq
	})
}

// RawICMP is ICMP over a raw socket (CAP_NET_RAW), for the privileged helper.
func RawICMP(ctx context.Context, ip [4]byte) (bool, error) {
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return false, fmt.Errorf("icmp socket: %w", err)
	}
	dst := net.IPv4(ip[0], ip[1], ip[2], ip[3])
	return echo(ctx, conn, &net.IPAddr{IP: dst}, echoID(), func(from net.Addr, b []byte, id uint16) bool {
		a, ok := from.(*net.IPAddr)
		return ok && a.IP.Equal(dst) && isEchoReply(b, id, echoSeq)
	})
}

const echoSeq = 1

func echoID() uint16 { return uint16(time.Now().UnixNano()) }

// echo sends one echo request with id on conn to dst and reads until match accepts a reply, ctx ends
// (false, nil) or the socket fails. On a datagram socket the kernel replaces id with its own. conn is closed
// on return.
func echo(ctx context.Context, conn net.PacketConn, dst net.Addr, id uint16, match func(from net.Addr, b []byte, id uint16) bool) (bool, error) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return false, err
		}
	}
	if _, err := conn.WriteTo(icmpEcho(id, echoSeq), dst); err != nil {
		return false, fmt.Errorf("icmp send: %w", err)
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()) {
				return false, nil
			}
			return false, fmt.Errorf("icmp receive: %w", err)
		}
		if match(from, buf[:n], id) {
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
