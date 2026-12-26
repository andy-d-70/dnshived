// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpprobe

import (
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestUDPPacketRoundTrip(t *testing.T) {
	p := udpBroadcastPacket(68, 67, []byte("hello"))
	if fold(onesSum(0, p[:20])) != 0 {
		t.Fatal("IP checksum does not verify")
	}
	if got, _, ok := udpPayload(p, 67); !ok || string(got) != "hello" {
		t.Fatalf("%q %v", got, ok)
	}
	if _, _, ok := udpPayload(p, 68); ok {
		t.Fatal("another port was accepted")
	}
	if _, _, ok := udpPayload(p[:27], 67); ok {
		t.Fatal("a short packet was accepted")
	}
}

// Run as root: DNSHIVED_NETNS_TEST=1 unshare -n go test -run TestProbeRawNoAddress ./internal/dhcpprobe
func TestProbeRawNoAddress(t *testing.T) {
	if os.Getenv("DNSHIVED_NETNS_TEST") == "" {
		t.Skip("needs root in a throwaway network namespace")
	}
	if ifs, err := net.Interfaces(); err != nil || len(ifs) != 1 {
		t.Fatalf("refusing to run outside an empty network namespace: %d interfaces, %v", len(ifs), err)
	}
	for _, c := range [][]string{
		{"link", "add", "c0", "type", "veth", "peer", "name", "s0"},
		{"link", "set", "c0", "up"}, {"link", "set", "s0", "up"},
		{"link", "add", "link", "c0", "name", "c0.15", "type", "vlan", "id", "15"},
		{"link", "add", "link", "s0", "name", "s0.15", "type", "vlan", "id", "15"},
		{"link", "set", "c0.15", "up"}, {"link", "set", "s0.15", "up"},
	} {
		if out, err := exec.Command("ip", c...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", c, err, out)
		}
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/c0.15/rp_filter", []byte("2"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv, err := listenRaw("s0.15", 67, true)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, _, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := append([]byte(nil), buf[:240]...)
			reply[0] = bootReply
			copy(reply[16:20], []byte{10, 15, 0, 77})
			reply = append(reply, optMessageType, 1, dhcpOffer, optServerID, 4, 10, 15, 0, 1, optEnd)
			if n < 240 || srv.broadcast(68, reply) != nil {
				return
			}
		}
	}()

	opts := DefaultOptions()
	opts.MAC = net.HardwareAddr{2, 0, 0, 0, 0, 15}
	res, err := ProbeRaw("c0.15", time.Second, opts)
	if err != nil || len(res.Offers) != 1 || res.Servers[0] != "10.15.0.1" || res.Offers[0].YourIP.String() != "10.15.0.77" {
		t.Fatalf("%+v %v", res, err)
	}
}
