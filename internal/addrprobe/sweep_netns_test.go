// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package addrprobe

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"dnshived/internal/nstest"
)

// A veth pair in a private namespace: the far end holds two addresses and answers name queries for one of them.
func TestSweep_RealPackets(t *testing.T) {
	nstest.WithDummyInterfaces(t, 0)
	cmd := exec.Command("ip", "-batch", "-")
	cmd.Stdin = strings.NewReader("link add va type veth peer name vb\nlink set va up\nlink set vb up\naddr add 10.99.0.5/24 dev vb\naddr add 10.99.0.9/24 dev vb\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("no veth: %v %s", err, out)
	}
	va, err := net.InterfaceByName("va")
	if err != nil {
		t.Fatal(err)
	}
	vb, err := net.InterfaceByName("vb")
	if err != nil {
		t.Fatal(err)
	}
	network := netip.MustParsePrefix("10.99.0.0/24")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	check := func(hosts []Host, name string) {
		t.Helper()
		if len(hosts) != 2 || hosts[0].IP != "10.99.0.5" || hosts[1].IP != "10.99.0.9" || hosts[0].MAC != vb.HardwareAddr.String() {
			t.Fatalf("hosts %+v", hosts)
		}
		if hosts[0].Name != name || hosts[1].Name != "" {
			t.Fatalf("names %+v", hosts)
		}
	}
	hosts, err := Sweep(ctx, va, network, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	check(hosts, "")

	fd, err := openPacket(vb, syscall.ETH_P_IP)
	if err != nil {
		t.Fatal(err)
	}
	stop, done := context.WithCancel(ctx)
	ended := make(chan struct{})
	defer func() { done(); <-ended; syscall.Close(fd) }()
	// The responder stays on this thread's namespace through its socket.
	go func() {
		defer close(ended)
		var peer [6]byte
		copy(peer[:], va.HardwareAddr)
		_ = receive(stop, fd, time.Minute, func(b []byte) error {
			if len(b) >= 28 && b[9] == syscall.IPPROTO_UDP && [4]byte(b[16:20]) == [4]byte{10, 99, 0, 5} {
				return sendPacket(fd, vb, syscall.ETH_P_IP, peer, reply([4]byte(b[12:16]), [4]byte{10, 99, 0, 5}, "mixer"))
			}
			return nil
		})
	}()
	hosts, err = Sweep(ctx, va, network, netip.MustParseAddr("10.99.0.200"))
	if err != nil {
		t.Fatal(err)
	}
	check(hosts, "mixer.local")

	if _, err := Sweep(ctx, va, network, netip.MustParseAddr("10.99.0.9")); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("an address in use must be refused: %v", err)
	}
}
