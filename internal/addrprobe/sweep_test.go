// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package addrprobe

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestSweepTargets(t *testing.T) {
	net24 := netip.MustParsePrefix("10.0.10.7/24")
	got, err := SweepTargets(net24, netip.MustParseAddr("10.0.10.9"))
	if err != nil || len(got) != 253 || got[0] != [4]byte{10, 0, 10, 1} || got[len(got)-1] != [4]byte{10, 0, 10, 254} {
		t.Fatalf("%d %v", len(got), err)
	}
	if got, err := SweepTargets(netip.MustParsePrefix("10.0.0.0/22"), netip.Addr{}); err != nil || len(got) != 1022 {
		t.Fatalf("/22: %d %v", len(got), err)
	}
	for name, p := range map[string]string{"too large": "10.0.0.0/21", "too small": "10.0.0.0/31", "v6": "2001:db8::/64"} {
		if _, err := SweepTargets(netip.MustParsePrefix(p), netip.Addr{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, a := range []string{"10.0.10.0", "10.0.10.255"} {
		if _, err := SweepTargets(net24, netip.MustParseAddr(a)); err == nil {
			t.Errorf("%s accepted as the sender", a)
		}
	}
	if _, err := SweepTargets(net24, netip.MustParseAddr("10.0.11.1")); err == nil {
		t.Error("a source outside the network was accepted")
	}
}

func TestARPSender(t *testing.T) {
	own, host := [6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 2}
	pkt := func(mac [6]byte, ip [4]byte) []byte {
		b := arpProbeFrame(mac, [4]byte{10, 0, 10, 1})
		copy(b[14:18], ip[:])
		return b
	}
	if ip, mac, ok := arpSender(pkt(host, [4]byte{10, 0, 10, 5}), own); !ok || ip != [4]byte{10, 0, 10, 5} || mac != host {
		t.Fatal("a host's ARP packet was not taken")
	}
	for name, b := range map[string][]byte{"our own": pkt(own, [4]byte{10, 0, 10, 5}), "a probe": pkt(host, [4]byte{}),
		"group MAC": pkt([6]byte{1, 0, 0, 0, 0, 2}, [4]byte{10, 0, 10, 5}), "short": pkt(host, [4]byte{10, 0, 10, 5})[:20]} {
		if _, _, ok := arpSender(b, own); ok {
			t.Errorf("%s was taken", name)
		}
	}
}

// reply builds a responder's answer to nameQuery(us, host), with a compressed owner name.
func reply(us, host [4]byte, name string) []byte {
	q := nameQuery(us, host)[28:]
	msg := append([]byte(nil), q...)
	msg[2], msg[7] = 0x84, 1
	msg = append(msg, 0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 120)
	var rdata []byte
	rdata = append(append(rdata, byte(len(name))), name...)
	rdata = append(rdata, 5, 'l', 'o', 'c', 'a', 'l', 0)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
	msg = append(msg, rdata...)
	b := nameQuery(host, us)[:28]
	binary.BigEndian.PutUint16(b[20:22], mdnsPort)
	binary.BigEndian.PutUint16(b[22:24], nameQueryPort)
	return append(b, msg...)
}

func TestNameQueryAndReply(t *testing.T) {
	us, host := [4]byte{10, 0, 10, 9}, [4]byte{10, 0, 10, 5}
	if q := nameQuery(us, host); icmpChecksum(q[:20]) != 0 || int(binary.BigEndian.Uint16(q[2:4])) != len(q) {
		t.Fatal("bad IP header")
	}
	if from, name, ok := parseNameReply(reply(us, host, "mixer"), us); !ok || from != host || name != "mixer.local" {
		t.Fatalf("%v %q %v", from, name, ok)
	}
	if _, _, ok := parseNameReply(reply(us, host, "mixer"), host); ok {
		t.Fatal("a reply to another address was taken")
	}
	loop := reply(us, host, "mixer")
	loop[28+12], loop[28+13] = 0xc0, 12
	if _, _, ok := parseNameReply(loop, us); ok {
		t.Fatal("a name pointing at itself was taken")
	}
}

func FuzzParseNameReply(f *testing.F) {
	us := [4]byte{10, 0, 10, 9}
	f.Add(reply(us, [4]byte{10, 0, 10, 5}, "mixer"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, name, ok := parseNameReply(b, us); ok && len(name) > 255 {
			t.Fatalf("name of %d bytes", len(name))
		}
		arpSender(b, [6]byte{})
	})
}
