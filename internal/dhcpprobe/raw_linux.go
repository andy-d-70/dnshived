// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpprobe

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"syscall"
	"time"
)

// ProbeRaw is ProbeWithOptions over a packet socket, for an interface without an IPv4 address: there the kernel's
// reverse path filter drops an offer before a UDP socket sees it. Needs CAP_NET_RAW and takes no lock.
func ProbeRaw(iface string, wait time.Duration, opts Options) (Result, error) {
	if len(opts.MAC) != 6 {
		return Result{}, fmt.Errorf("MAC must be 6 bytes, got %d", len(opts.MAC))
	}
	pc, err := listenRaw(iface, 68, !opts.NoPromisc)
	if err != nil {
		return Result{}, fmt.Errorf("packet socket on %s: %w", iface, err)
	}
	defer pc.Close()

	xid := rand.Uint32()
	start := time.Now()
	if err := pc.broadcast(67, buildDiscover(xid, opts.MAC, true, opts.Request...)); err != nil {
		return Result{}, fmt.Errorf("send DISCOVER: %w", err)
	}
	offers := collect(pc, xid, opts.MAC, wait, start, false, 0)
	res := Result{Offers: offers, Servers: distinctServers(offers), Verdict: VerdictOK}
	switch {
	case len(offers) == 0:
		res.Verdict = VerdictNoAnswer
	case len(res.Servers) > 1:
		res.Verdict = VerdictDualActive
	}
	return res, nil
}

// rawConn carries the payloads of IPv4/UDP datagrams for one local port.
type rawConn struct {
	f       *os.File
	ifindex int
	port    uint16
	buf     [2048]byte
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func listenRaw(iface string, port uint16, promisc bool) (*rawConn, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	// Protocol 0 until bind, so nothing from other interfaces is queued first.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "packet:"+iface)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: ifi.Index}); err != nil {
		f.Close()
		return nil, err
	}
	// Some servers unicast the offer to the client MAC despite the broadcast flag. Dropped with the socket.
	// struct packet_mreq; SOL_PACKET and PACKET_MR_PROMISC are not in package syscall.
	const solPacket, mrPromisc = 263, 1
	var mreq [16]byte
	binary.NativeEndian.PutUint32(mreq[0:], uint32(ifi.Index))
	binary.NativeEndian.PutUint16(mreq[4:], mrPromisc)
	if promisc {
		if err := syscall.SetsockoptString(fd, solPacket, syscall.PACKET_ADD_MEMBERSHIP, string(mreq[:])); err != nil {
			f.Close()
			return nil, err
		}
	}
	return &rawConn{f: f, ifindex: ifi.Index, port: port}, nil
}

func (c *rawConn) broadcast(dstPort uint16, payload []byte) error {
	sc, err := c.f.SyscallConn()
	if err != nil {
		return err
	}
	to := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: c.ifindex, Halen: 6,
		Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	pkt := udpBroadcastPacket(c.port, dstPort, payload)
	var serr error
	if err := sc.Write(func(fd uintptr) bool {
		serr = syscall.Sendto(int(fd), pkt, 0, to)
		return serr != syscall.EAGAIN
	}); err != nil {
		return err
	}
	return serr
}

func onesSum(sum uint32, b []byte) uint32 {
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// udpBroadcastPacket builds an IPv4 datagram from 0.0.0.0 to 255.255.255.255.
func udpBroadcastPacket(srcPort, dstPort uint16, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[16:20], []byte{255, 255, 255, 255})
	binary.BigEndian.PutUint16(p[10:], fold(onesSum(0, p[:20])))
	udp := p[20:]
	binary.BigEndian.PutUint16(udp, srcPort)
	binary.BigEndian.PutUint16(udp[2:], dstPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	ck := fold(onesSum(onesSum(17+uint32(len(udp)), p[12:20]), udp))
	if ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], ck)
	return p
}

// udpPayload returns the payload and sender of an unfragmented IPv4/UDP packet to port.
func udpPayload(p []byte, port uint16) ([]byte, net.IP, bool) {
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 17 || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return nil, nil, false
	}
	ihl, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:]))
	if ihl < 20 || total > len(p) || total < ihl+8 {
		return nil, nil, false
	}
	udp := p[ihl:total]
	n := int(binary.BigEndian.Uint16(udp[4:]))
	if binary.BigEndian.Uint16(udp[2:]) != port || n < 8 || n > len(udp) {
		return nil, nil, false
	}
	return udp[8:n], net.IPv4(p[12], p[13], p[14], p[15]), true
}

func (c *rawConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, err := c.f.Read(c.buf[:])
		if err != nil {
			return 0, nil, err
		}
		if payload, src, ok := udpPayload(c.buf[:n], c.port); ok {
			return copy(b, payload), &net.UDPAddr{IP: src, Port: 67}, nil
		}
	}
}

func (c *rawConn) WriteTo([]byte, net.Addr) (int, error) { return 0, os.ErrInvalid }
func (c *rawConn) Close() error                          { return c.f.Close() }
func (c *rawConn) LocalAddr() net.Addr                   { return &net.UDPAddr{Port: int(c.port)} }
func (c *rawConn) SetDeadline(t time.Time) error         { return c.f.SetDeadline(t) }
func (c *rawConn) SetReadDeadline(t time.Time) error     { return c.f.SetReadDeadline(t) }
func (c *rawConn) SetWriteDeadline(t time.Time) error    { return c.f.SetWriteDeadline(t) }
