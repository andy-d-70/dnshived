package main

import (
	"fmt"
	"net"
	"sync"
	"time"

	"dnshived/internal/dhcpprobe"
	"dnshived/internal/probehelper"
)

const (
	dhcpDiscoverWait  = 4 * time.Second
	maxDiscoverOffers = 16
)

var (
	dhcpDiscoverMu sync.Mutex
	probeRawFn     = dhcpprobe.ProbeRaw
)

// dhcpDiscover returns one offer per DHCP server answering on the VLAN.
func dhcpDiscover(req Request) ([]probehelper.DHCPOffer, error) {
	if err := validateInterfaceReq(req); err != nil {
		return nil, err
	}
	if req.VLANID < 2 {
		return nil, fmt.Errorf("dhcp-discover needs a VLAN")
	}
	mac, err := net.ParseMAC(req.MAC)
	if err != nil || len(mac) != 6 || mac[0]&3 != 2 {
		return nil, fmt.Errorf("%q is not a locally administered unicast MAC", req.MAC)
	}
	if len(req.Params) > 64 {
		return nil, fmt.Errorf("at most 64 requested options")
	}
	if !dhcpDiscoverMu.TryLock() {
		return nil, fmt.Errorf("another DHCP discover is running")
	}
	defer dhcpDiscoverMu.Unlock()

	opts := dhcpprobe.DefaultOptions()
	opts.MAC, opts.Request = mac, req.Params
	res, err := probeRawFn(fmt.Sprintf("%s.%d", req.Parent, req.VLANID), dhcpDiscoverWait, opts)
	if err != nil {
		return nil, err
	}
	var out []probehelper.DHCPOffer
	seen := map[string]bool{}
	for _, o := range res.Offers {
		if o.ServerID == nil || seen[o.ServerID.String()] || len(out) == maxDiscoverOffers {
			continue
		}
		seen[o.ServerID.String()] = true
		out = append(out, probehelper.DHCPOffer{Server: o.ServerID.String(), Offered: o.YourIP.String(), Options: o.Options})
	}
	return out, nil
}
