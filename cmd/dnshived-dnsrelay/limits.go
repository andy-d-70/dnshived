// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"sync"
	"sync/atomic"
)

// Limits of one VLAN follow the number of hosts its subnet can hold, so that a small VLAN cannot take what a large
// one needs and no VLAN takes everything.
const (
	ifaceRatePerHost = 20
	ifaceRateMin     = 2000
	ifaceRateMax     = 100000
	ifaceWaitingMin  = 100
)

var forwardsByIface sync.Map // interface name -> *atomic.Int64, kept across reloads

func ifaceForwards(name string) *atomic.Int64 {
	v, _ := forwardsByIface.LoadOrStore(name, new(atomic.Int64))
	return v.(*atomic.Int64)
}

func subnetHosts(subnet *net.IPNet) int {
	if subnet == nil {
		return 0
	}
	ones, bits := subnet.Mask.Size()
	return 1<<min(bits-ones, 24) - 2
}

// scaleLimits sizes the limits nobody configured by the VLAN's subnet: queries per second of the whole VLAN, and how
// many of its queries may wait at the resolver at once.
func scaleLimits(acl *resolvedACL, name string, subnet *net.IPNet) {
	hosts := subnetHosts(subnet)
	c := conf()
	override := c.InterfaceACLs[name]
	if c.ifaceRateDefault && override.InterfaceRateLimit == nil {
		acl.interfaceRateLimit = min(max(hosts*ifaceRatePerHost, ifaceRateMin), ifaceRateMax)
		if override.InterfaceRateBurst == nil {
			acl.interfaceRateBurst = 2 * acl.interfaceRateLimit
		}
	}
	acl.forwardCap = int64(min(max(hosts, ifaceWaitingMin), max(c.MaxOutstanding/4, ifaceWaitingMin), c.MaxOutstanding))
	acl.forwards = ifaceForwards(name)
	acl.counters = countersFor(name)
}

// acquireIfaceForward takes one of the VLAN's slots for a query waiting at the resolver.
func acquireIfaceForward(acl *resolvedACL) (release func(), ok bool) {
	if acl == nil || acl.forwards == nil || acl.forwardCap <= 0 {
		return func() {}, true
	}
	if acl.forwards.Add(1) > acl.forwardCap {
		acl.forwards.Add(-1)
		return nil, false
	}
	return func() { acl.forwards.Add(-1) }, true
}
