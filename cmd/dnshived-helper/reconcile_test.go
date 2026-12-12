// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"testing"
	"time"
)

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip.To4()
	return n
}

func TestStaleIPv4(t *testing.T) {
	node := net.ParseIP("10.1.1.2")
	vip := net.ParseIP("10.1.1.254")
	cases := []struct {
		name  string
		addrs []net.Addr
		keep  []net.IP
		want  []string
	}{
		{
			name:  "node and vip kept",
			addrs: []net.Addr{mustCIDR(t, "10.1.1.2/24"), mustCIDR(t, "10.1.1.254/24")},
			keep:  []net.IP{node, vip},
		},
		{
			name:  "unknown address removed",
			addrs: []net.Addr{mustCIDR(t, "10.1.1.2/24"), mustCIDR(t, "10.9.9.9/24")},
			keep:  []net.IP{node, vip},
			want:  []string{"10.9.9.9/24"},
		},
		{
			name:  "vip removed when not kept",
			addrs: []net.Addr{mustCIDR(t, "10.1.1.2/24"), mustCIDR(t, "10.1.1.254/24")},
			keep:  []net.IP{node, nil},
			want:  []string{"10.1.1.254/24"},
		},
		{
			name:  "ipv6 ignored",
			addrs: []net.Addr{&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}},
			keep:  []net.IP{node, vip},
		},
		{
			name:  "nothing kept removes every ipv4",
			addrs: []net.Addr{mustCIDR(t, "10.1.1.2/24")},
			want:  []string{"10.1.1.2/24"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := staleIPv4(tc.addrs, tc.keep...)
			if len(got) != len(tc.want) {
				t.Fatalf("staleIPv4 = %v, want %v", got, tc.want)
			}
			for i, n := range got {
				if n.String() != tc.want[i] {
					t.Fatalf("staleIPv4[%d] = %s, want %s", i, n, tc.want[i])
				}
			}
		})
	}
}

func TestHasAddr_SameAddressAndPrefixOnly(t *testing.T) {
	_, n24, _ := net.ParseCIDR("192.168.2.52/24")
	n24.IP = net.ParseIP("192.168.2.52").To4()
	_, n16, _ := net.ParseCIDR("10.0.0.5/16")
	n16.IP = net.ParseIP("10.0.0.5").To4()
	addrs := []net.Addr{n24, n16}
	if !hasAddr(addrs, "192.168.2.52/24") {
		t.Error("the node address with its prefix is there")
	}
	if hasAddr(addrs, "192.168.2.52/16") {
		t.Error("another prefix must be added again")
	}
	if hasAddr(addrs, "192.168.2.53/24") || hasAddr(addrs, "bogus") {
		t.Error("a missing or invalid address is not there")
	}
}

func TestIsLinkUp_LoopbackIsUpAndAMissingLinkIsNot(t *testing.T) {
	if !isLinkUp("lo") {
		t.Error("lo is up on every test host")
	}
	if isLinkUp("no-such-link-xyz") {
		t.Error("a missing link is not up")
	}
}

func TestLinkAddrs_LoopbackFromSysfsIndex(t *testing.T) {
	addrs, err := linkAddrs("lo")
	if err != nil {
		t.Fatalf("linkAddrs(lo): %v", err)
	}
	if !hasAddr(addrs, "127.0.0.1/8") {
		t.Errorf("lo addresses = %v, want 127.0.0.1/8", addrs)
	}
	if hasAddr(addrs, "127.0.0.1/24") {
		t.Error("hasAddr must match address and prefix")
	}
	if _, err := linkAddrs("definitely-missing-xyz"); err == nil {
		t.Error("linkAddrs of a missing link must fail")
	}
}

func TestReadLinkAttr_RefusesPathTricks(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../lo", "lo/../lo", "a/b"} {
		if _, ok := readLinkAttr(name, "flags"); ok {
			t.Errorf("readLinkAttr(%q) succeeded, want refused", name)
		}
	}
}

func TestHostAddrs_ReusedUntilAnIPCommandOrExpiry(t *testing.T) {
	old := takeHostAddrs
	t.Cleanup(func() { takeHostAddrs = old; addrSnap.drop() })
	addrSnap.drop()
	calls := 0
	takeHostAddrs = func() (map[int][]net.Addr, error) { calls++; return map[int][]net.Addr{}, nil }

	for range 20 {
		if _, err := hostAddrs(); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("20 lookups took %d kernel dumps, want 1", calls)
	}
	if err := run("ip", "-V"); err != nil {
		t.Skipf("ip not usable here: %v", err)
	}
	hostAddrs()
	if calls != 2 {
		t.Errorf("after an ip command the next lookup must read the kernel again, dumps = %d", calls)
	}
	addrSnap.mu.Lock()
	addrSnap.at = time.Now().Add(-addrSnapTTL - time.Second)
	addrSnap.mu.Unlock()
	hostAddrs()
	if calls != 3 {
		t.Errorf("an expired listing must be read again, dumps = %d", calls)
	}
}
