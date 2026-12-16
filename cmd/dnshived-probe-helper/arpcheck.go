package main

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"dnshived/internal/addrprobe"
)

const maxARPCheckAddrs = 16

var arpFn = addrprobe.ARP

// arpCheck returns those of req.Addrs that a host on the VLAN claims (RFC 5227 probes).
func arpCheck(req Request) ([]string, error) {
	if err := validateInterfaceReq(req); err != nil {
		return nil, err
	}
	if req.VLANID < 1 {
		return nil, fmt.Errorf("arp-check needs a VLAN")
	}
	if len(req.Addrs) == 0 || len(req.Addrs) > maxARPCheckAddrs {
		return nil, fmt.Errorf("between 1 and %d addresses", maxARPCheckAddrs)
	}
	addrs := make([]netip.Addr, len(req.Addrs))
	for i, s := range req.Addrs {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("%q is not an IPv4 address", s)
		}
		addrs[i] = a
	}
	iface := fmt.Sprintf("%s.%d", req.Parent, req.VLANID)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	used := make([]bool, len(addrs))
	errs := make([]error, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			used[i], errs[i] = arpFn(ctx, iface, a.As4())
		}()
	}
	wg.Wait()
	var out []string
	for i, a := range addrs {
		if errs[i] != nil {
			return nil, fmt.Errorf("check %s: %w", a, errs[i])
		}
		if used[i] {
			out = append(out, a.String())
		}
	}
	return out, nil
}
