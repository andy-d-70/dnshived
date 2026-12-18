// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"dnshived/internal/addrprobe"
)

// Two passes over a /22 and the name queries stay well inside this.
const arpSweepWait = 60 * time.Second

var (
	sweepBusy atomic.Bool
	sweepFn   = func(ctx context.Context, iface string, network netip.Prefix, source netip.Addr) ([]addrprobe.Host, error) {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return nil, err
		}
		return addrprobe.Sweep(ctx, ifi, network, source)
	}
)

// arpSweep lists the hosts of req.Network on the VLAN; req.Addr is the optional source address. One at a time.
func arpSweep(req Request) ([]addrprobe.Host, error) {
	addr := req.Addr
	req.Addr = ""
	if err := validateInterfaceReq(req); err != nil {
		return nil, err
	}
	if req.VLANID < 1 {
		return nil, fmt.Errorf("arp-sweep needs a VLAN")
	}
	network, err := netip.ParsePrefix(req.Network)
	if err != nil {
		return nil, fmt.Errorf("network %q: %w", req.Network, err)
	}
	var source netip.Addr
	if addr != "" {
		if source, err = netip.ParseAddr(addr); err != nil || !source.Is4() {
			return nil, fmt.Errorf("%q is not an IPv4 address", addr)
		}
	}
	if _, err := addrprobe.SweepTargets(network, source); err != nil {
		return nil, err
	}
	if !sweepBusy.CompareAndSwap(false, true) {
		return nil, errors.New("another client search is running")
	}
	defer sweepBusy.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), arpSweepWait)
	defer cancel()
	return sweepFn(ctx, fmt.Sprintf("%s.%d", req.Parent, req.VLANID), network, source)
}
