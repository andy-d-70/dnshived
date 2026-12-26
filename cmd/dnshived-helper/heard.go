// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"dnshived/internal/dhcpprobe"
	"dnshived/internal/ifname"
)

const heardWait = time.Second

var heardProbeFn = dhcpprobe.ProbeRaw

// dhcpHeard reports, per item, "heard" when another server answers a DHCPDISCOVER on the scope's network with the
// scope's server identifier. A packet socket never sees what this host sends, so the answer is another server's.
func dhcpHeard(req Request) ([]string, error) {
	if len(req.Items) > maxBatchItems {
		return nil, fmt.Errorf("%d interfaces in one request, at most %d", len(req.Items), maxBatchItems)
	}
	mac, err := net.ParseMAC(req.MAC)
	if err != nil || len(mac) != 6 || mac[0]&3 != 2 {
		return nil, fmt.Errorf("%q is not a locally administered unicast MAC", req.MAC)
	}
	results := make([]string, len(req.Items))
	var wg sync.WaitGroup
	for i, it := range req.Items {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = heardOn(it, mac)
		}()
	}
	wg.Wait()
	return results, nil
}

func heardOn(it InterfaceItem, mac net.HardwareAddr) string {
	if err := it.check(); err != nil {
		return "error: " + err.Error()
	}
	vip, _, _ := strings.Cut(it.VIP, "/")
	server, err := netip.ParseAddr(vip)
	if err != nil {
		return "error: no virtual address"
	}
	opts := dhcpprobe.DefaultOptions()
	// Promiscuous mode would log two kernel messages per network per probe; replies are asked to be broadcast.
	opts.MAC, opts.NoPromisc = mac, true
	res, err := heardProbeFn(ifname.InterfaceName(it.Parent, it.VLANID), heardWait, opts)
	if err != nil {
		return "error: " + err.Error()
	}
	for _, o := range res.Offers {
		if got, ok := netip.AddrFromSlice(o.ServerID.To4()); ok && got == server {
			return "heard"
		}
	}
	return ""
}
