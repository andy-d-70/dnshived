// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package addrprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// Host is one host a sweep found.
type Host struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Name string `json:"name,omitempty"`
}

const (
	// MinSweepBits bounds a sweep to 1024 addresses.
	MinSweepBits = 22
	sweepGap     = 10 * time.Millisecond
	sweepListen  = 2 * time.Second
	// maxSweepHosts bounds the answer: a proxy-ARP or hostile host can claim every address with many MACs.
	maxSweepHosts = 2048
	mdnsPort      = 5353
	nameQueryPort = 40353
)

// SweepTargets are the host addresses of network, without source.
func SweepTargets(network netip.Prefix, source netip.Addr) ([][4]byte, error) {
	if !network.Addr().Is4() || network.Bits() < MinSweepBits || network.Bits() > 30 {
		return nil, fmt.Errorf("a network from /%d to /30 is needed, got %s", MinSweepBits, network)
	}
	network = network.Masked()
	if source.IsValid() && !network.Contains(source) {
		return nil, fmt.Errorf("%s is not in %s", source, network)
	}
	base := binary.BigEndian.Uint32(network.Addr().AsSlice())
	size := uint32(1) << (32 - network.Bits())
	if source.IsValid() {
		if off := binary.BigEndian.Uint32(source.AsSlice()) - base; off == 0 || off == size-1 {
			return nil, fmt.Errorf("%s is not a host address of %s", source, network)
		}
	}
	out := make([][4]byte, 0, size-2)
	for i := uint32(1); i < size-1; i++ {
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], base+i)
		if source.IsValid() && netip.AddrFrom4(a) == source {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

// arpSender is the address an ARP packet of another host claims for itself; probes (sender 0.0.0.0) claim none.
func arpSender(b []byte, own [6]byte) (ip [4]byte, mac [6]byte, ok bool) {
	if len(b) < arpLen || binary.BigEndian.Uint16(b[0:2]) != 1 || binary.BigEndian.Uint16(b[2:4]) != 0x0800 || b[4] != 6 || b[5] != 4 {
		return ip, mac, false
	}
	mac, ip = [6]byte(b[8:14]), [4]byte(b[14:18])
	if mac == own || mac == [6]byte{} || mac[0]&1 != 0 || ip == [4]byte{} {
		return ip, mac, false
	}
	return ip, mac, true
}

// Sweep asks every address of network on ifi who has it. Without source the requests are RFC 5227 probes, so the
// sender needs no address; with source they carry it, and each host found is asked its mDNS name. source must be
// free: the sweep fails if a host claims it. Needs CAP_NET_RAW.
func Sweep(ctx context.Context, ifi *net.Interface, network netip.Prefix, source netip.Addr) ([]Host, error) {
	targets, err := SweepTargets(network, source)
	if err != nil {
		return nil, err
	}
	if len(ifi.HardwareAddr) != 6 {
		return nil, fmt.Errorf("interface %s has no Ethernet address", ifi.Name)
	}
	var mac, broadcast [6]byte
	copy(mac[:], ifi.HardwareAddr)
	broadcast = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	var src [4]byte
	if source.IsValid() {
		src = source.As4()
		// Asked first, before the address is used as ours.
		first, cancel := context.WithTimeout(ctx, time.Second)
		used, err := ARPOn(first, ifi, src)
		cancel()
		if err != nil {
			return nil, err
		}
		if used {
			return nil, fmt.Errorf("%s is in use on this VLAN", source)
		}
	}
	arp, err := openPacket(ifi, etherTypeARP)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(arp)

	wanted := make(map[[4]byte]bool, len(targets))
	for _, t := range targets {
		wanted[t] = true
	}
	found := map[[4]byte][][6]byte{}
	total := 0
	take := func(b []byte) error {
		ip, m, ok := arpSender(b, mac)
		if !ok {
			return nil
		}
		if source.IsValid() && ip == src {
			return fmt.Errorf("%s is in use on this VLAN", source)
		}
		if wanted[ip] && total < maxSweepHosts && !slices.Contains(found[ip], m) {
			found[ip] = append(found[ip], m)
			total++
		}
		return nil
	}
	// Two passes: a lost request or answer must not hide a host.
	for range 2 {
		for _, t := range targets {
			if len(found[t]) > 0 {
				continue
			}
			frame := arpProbeFrame(mac, t)
			copy(frame[14:18], src[:])
			if err := sendPacket(arp, ifi, etherTypeARP, broadcast, frame); err != nil {
				return nil, fmt.Errorf("arp send: %w", err)
			}
			if err := receive(ctx, arp, sweepGap, take); err != nil {
				return nil, err
			}
		}
		if err := receive(ctx, arp, sweepListen, take); err != nil {
			return nil, err
		}
	}

	names := map[[4]byte]string{}
	if source.IsValid() && total > 0 {
		if err := askNames(ctx, ifi, arp, mac, src, found, names); err != nil {
			return nil, err
		}
	}
	out := make([]Host, 0, total)
	for _, t := range targets {
		for _, m := range found[t] {
			out = append(out, Host{IP: netip.AddrFrom4(t).String(), MAC: net.HardwareAddr(m[:]).String(), Name: names[t]})
		}
	}
	return out, nil
}

// askNames sends each host a unicast mDNS reverse query (RFC 6762 5.5) and keeps the names they answer with.
func askNames(ctx context.Context, ifi *net.Interface, arp int, mac [6]byte, src [4]byte, found map[[4]byte][][6]byte, names map[[4]byte]string) error {
	ipfd, err := openPacket(ifi, syscall.ETH_P_IP)
	if err != nil {
		return err
	}
	defer syscall.Close(ipfd)
	take := func(b []byte) error {
		if from, name, ok := parseNameReply(b, src); ok && len(found[from]) > 0 {
			names[from] = name
		}
		return nil
	}
	// A host that does not know the sender's MAC yet asks for it; an unanswered ARP request loses the reply.
	answer := func(b []byte) error {
		if len(b) >= arpLen && binary.BigEndian.Uint16(b[6:8]) == 1 && [4]byte(b[24:28]) == src && [4]byte(b[14:18]) != ([4]byte{}) {
			var to [6]byte
			copy(to[:], b[8:14])
			reply := arpProbeFrame(mac, [4]byte(b[14:18]))
			binary.BigEndian.PutUint16(reply[6:8], 2)
			copy(reply[14:18], src[:])
			copy(reply[18:24], to[:])
			return sendPacket(arp, ifi, etherTypeARP, to, reply)
		}
		return nil
	}
	wait := func(d time.Duration) error {
		if err := receive(ctx, arp, sweepGap, answer); err != nil {
			return err
		}
		return receive(ctx, ipfd, d, take)
	}
	for ip, macs := range found {
		if err := sendPacket(ipfd, ifi, syscall.ETH_P_IP, macs[0], nameQuery(src, ip)); err != nil {
			return fmt.Errorf("name query: %w", err)
		}
		if err := wait(sweepGap); err != nil {
			return err
		}
	}
	for end := time.Now().Add(sweepListen); time.Now().Before(end); {
		if err := wait(100 * time.Millisecond); err != nil {
			return err
		}
	}
	return nil
}

func openPacket(ifi *net.Interface, proto uint16) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(proto)))
	if err != nil {
		return -1, fmt.Errorf("packet socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifi.Index}); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("packet bind: %w", err)
	}
	return fd, nil
}

func sendPacket(fd int, ifi *net.Interface, proto uint16, to [6]byte, b []byte) error {
	dst := &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifi.Index, Halen: 6}
	copy(dst.Addr[:], to[:])
	return syscall.Sendto(fd, b, 0, dst)
}

// receive hands every packet arriving on fd within d to take.
func receive(ctx context.Context, fd int, d time.Duration, take func([]byte) error) error {
	buf := make([]byte, 1600)
	for end := time.Now().Add(d); ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		left := time.Until(end)
		if left <= 0 {
			return nil
		}
		tv := syscall.NsecToTimeval(max(min(left, recvSlice), time.Millisecond).Nanoseconds())
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
			return err
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("packet receive: %w", err)
		}
		if err := take(buf[:n]); err != nil {
			return err
		}
	}
}

// nameQuery is the IPv4 packet asking dst for the PTR name of its own address.
func nameQuery(src, dst [4]byte) []byte {
	q := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{fmt.Sprint(dst[3]), fmt.Sprint(dst[2]), fmt.Sprint(dst[1]), fmt.Sprint(dst[0]), "in-addr", "arpa"} {
		q = append(append(q, byte(len(label))), label...)
	}
	q = append(q, 0, 0, 12, 0, 1)

	b := make([]byte, 28, 28+len(q))
	b[0], b[8], b[9] = 0x45, 255, syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(b[2:4], uint16(28+len(q)))
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[10:12], icmpChecksum(b[:20]))
	binary.BigEndian.PutUint16(b[20:22], nameQueryPort)
	binary.BigEndian.PutUint16(b[22:24], mdnsPort)
	binary.BigEndian.PutUint16(b[24:26], uint16(8+len(q)))
	// UDP checksum 0: none, allowed over IPv4.
	return append(b, q...)
}

// parseNameReply reads a unicast mDNS answer sent to our query port: who sent it and the first PTR name in it.
func parseNameReply(b []byte, to [4]byte) (from [4]byte, name string, ok bool) {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != syscall.IPPROTO_UDP || [4]byte(b[16:20]) != to {
		return from, "", false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+8+12 {
		return from, "", false
	}
	udp := b[ihl:]
	if binary.BigEndian.Uint16(udp[0:2]) != mdnsPort || binary.BigEndian.Uint16(udp[2:4]) != nameQueryPort {
		return from, "", false
	}
	msg := udp[8:]
	if msg[2]&0x80 == 0 {
		return from, "", false
	}
	off := 12
	for range binary.BigEndian.Uint16(msg[4:6]) {
		_, next, ok := dnsName(msg, off)
		if !ok || next+4 > len(msg) {
			return from, "", false
		}
		off = next + 4
	}
	for range binary.BigEndian.Uint16(msg[6:8]) {
		_, next, ok := dnsName(msg, off)
		if !ok || next+10 > len(msg) {
			return from, "", false
		}
		typ, size := binary.BigEndian.Uint16(msg[next:]), int(binary.BigEndian.Uint16(msg[next+8:]))
		off = next + 10 + size
		if off > len(msg) {
			return from, "", false
		}
		if typ == 12 {
			name, _, ok := dnsName(msg, next+10)
			return [4]byte(b[12:16]), name, ok && name != ""
		}
	}
	return from, "", false
}

// dnsName reads the name at off and returns where the record continues.
func dnsName(msg []byte, off int) (name string, next int, ok bool) {
	var out []byte
	for jumps := 0; ; {
		if off < 0 || off >= len(msg) {
			return "", 0, false
		}
		n := int(msg[off])
		switch {
		case n == 0:
			if next == 0 {
				next = off + 1
			}
			return string(out), next, true
		case n&0xc0 == 0xc0:
			if off+1 >= len(msg) || jumps > 16 {
				return "", 0, false
			}
			if next == 0 {
				next = off + 2
			}
			off = int(n&0x3f)<<8 | int(msg[off+1])
			jumps++
		case n > 63 || off+1+n > len(msg) || len(out)+n+1 > 255:
			return "", 0, false
		default:
			if len(out) > 0 {
				out = append(out, '.')
			}
			out = append(out, msg[off+1:off+1+n]...)
			off += 1 + n
		}
	}
}
