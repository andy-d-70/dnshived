// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"testing"
)

func TestScaleLimits(t *testing.T) {
	old := conf()
	t.Cleanup(func() { cfgPtr.Store(old) })
	parse := func(extra string) {
		c, err := parseConfig([]byte(`{"upstreams":["192.0.2.1"],"allowed_interfaces":["x"]` + extra + `}`))
		if err != nil {
			t.Fatal(err)
		}
		cfgPtr.Store(c)
	}
	net4 := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, tc := range []struct {
		subnet, extra     string
		rate, burst, wait int
	}{
		{"192.0.2.0/29", "", 2000, 4000, 100},
		{"192.0.2.0/24", "", 5080, 10160, 254},
		{"10.0.0.0/16", "", 100000, 200000, 2500},
		{"192.0.2.0/24", `,"interface_rate_limit":7`, 7, 14, 254},
		{"10.0.0.0/16", `,"max_outstanding":100`, 100000, 200000, 100},
	} {
		parse(tc.extra)
		acl, err := resolveACL("x")
		if err != nil {
			t.Fatal(err)
		}
		scaleLimits(acl, "x", net4(tc.subnet))
		if acl.interfaceRateLimit != tc.rate || acl.interfaceRateBurst != tc.burst || acl.forwardCap != int64(tc.wait) {
			t.Errorf("%s%s: rate %d burst %d waiting %d, want %d %d %d", tc.subnet, tc.extra, acl.interfaceRateLimit, acl.interfaceRateBurst, acl.forwardCap, tc.rate, tc.burst, tc.wait)
		}
	}
}

func TestIfaceForwardCap(t *testing.T) {
	a := &resolvedACL{forwardCap: 2, forwards: ifaceForwards("cap-a")}
	b := &resolvedACL{forwardCap: 2, forwards: ifaceForwards("cap-b")}
	r1, ok1 := acquireIfaceForward(a)
	_, ok2 := acquireIfaceForward(a)
	if !ok1 || !ok2 {
		t.Fatal("within the cap")
	}
	if _, ok := acquireIfaceForward(a); ok {
		t.Fatal("a third waiting query on a VLAN capped at two")
	}
	if _, ok := acquireIfaceForward(b); !ok {
		t.Fatal("one VLAN at its cap must not stop another")
	}
	r1()
	if _, ok := acquireIfaceForward(a); !ok {
		t.Fatal("a released slot is free again")
	}
	if ifaceForwards("cap-a") != a.forwards {
		t.Fatal("the count of an interface survives a reload")
	}
	if _, ok := acquireIfaceForward(nil); !ok {
		t.Fatal("no ACL, no cap")
	}
}
