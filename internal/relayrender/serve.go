// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcpcentralrender"
	"dnshived/internal/dhcpserver"
)

// LocalServeStatus says, for every scope with dhcp_local_server set, why the relay does not answer it
// itself ("" = it does).
func LocalServeStatus(cluster config.Cluster, opts Options) map[string]string {
	out := map[string]string{}
	for name, sc := range cluster.Scopes {
		if !cluster.OwnDHCP(sc) {
			continue
		}
		_, why := serveScope(cluster, name, opts)
		out[name] = why
	}
	return out
}

// ServeCheck says why the scope cannot be answered by the relays' own server ("" = it can), leaving out the
// multi-core lease replication condition the render checks live.
func ServeCheck(cluster config.Cluster, name string) string {
	// node_ip is each core's own and filled in after a commit: a scope being added has none yet.
	if sc, ok := cluster.Scopes[name]; ok && sc.NodeIP == "" {
		sc.NodeIP = sc.VIP
		cluster.Scopes = map[string]config.ScopeConfig{name: sc}
	}
	_, why := serveScope(cluster, name, Options{LeaseSync: true})
	return why
}

func (o Options) skip(format string, a ...any) {
	if o.Skipped != nil {
		*o.Skipped = append(*o.Skipped, fmt.Sprintf(format, a...))
	}
}

// serveScope converts one scope into the local server's configuration, from the same answer the central
// dnsmasq gets. A scope it cannot convert faithfully keeps forwarding; why says the reason.
func serveScope(cluster config.Cluster, name string, opts Options) (*dhcpserver.Scope, string) {
	if len(cluster.Peers) > 0 && !opts.LeaseSync {
		return nil, "the cluster has more than one core and lease replication is not running (lease store off or without a leader)"
	}
	sc := cluster.Scopes[name]
	ans, ok := dhcpcentralrender.ScopeAnswer(cluster, name)
	if !ok {
		return nil, "the scope is not complete (VIP, gateway, range)"
	}
	lease, err := ParseLeaseTime(ans.LeaseTime)
	if opts.SkipBadOptions && (err != nil || !leaseWithinLimits(lease)) {
		opts.skip("lease time %q cannot be used, the default is used", ans.LeaseTime)
		lease, err = dhcpserver.DefaultLeaseTime, nil
	}
	if err != nil {
		return nil, err.Error()
	}
	vip, err := netip.ParsePrefix(sc.VIP)
	if err != nil {
		return nil, "the VIP is not an address with a prefix"
	}
	out := &dhcpserver.Scope{
		Name: name, Subnet: vip.Masked(), ServerID: vip.Addr(),
		LeaseTime: dhcpserver.Duration(lease), MinLease: dhcpserver.Duration(dhcpserver.DefaultMinLease),
		MaxLease: dhcpserver.Duration(dhcpserver.DefaultMaxLease),
		Part:     opts.Part, Parts: opts.Parts,
	}
	if out.LeaseTime != dhcpserver.InfiniteLease {
		out.MaxLease = max(out.MaxLease, out.LeaseTime)
	}
	if out.RangeStart, err = netip.ParseAddr(ans.RangeStart); err != nil {
		return nil, "the range start is not an address"
	}
	if out.RangeEnd, err = netip.ParseAddr(ans.RangeEnd); err != nil {
		return nil, "the range end is not an address"
	}
	gw, err := netip.ParseAddr(ans.Router)
	if err != nil {
		return nil, "the gateway is not an address"
	}
	out.Routers = []netip.Addr{gw}
	for _, d := range strings.Split(ans.DNSServers, ",") {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		a, err := netip.ParseAddr(d)
		if err != nil && opts.SkipBadOptions {
			opts.skip("client DNS server %q is not an address", d)
			continue
		}
		if err != nil {
			return nil, fmt.Sprintf("the client DNS server %q is not an address", d)
		}
		out.DNSServers = append(out.DNSServers, a)
	}
	if sc.DHCPNoPing {
		out.Probe = dhcpserver.ProbeOff
	}
	out.Authoritative = sc.DHCPAuthoritative != nil && *sc.DHCPAuthoritative
	if why := addOptions(out, ans.Options, optEnv{self: vip.Addr(), scope: name}, opts.SkipBadOptions); why != "" {
		return nil, why
	}
	for _, r := range sc.Reservations {
		res, err := convertReservation(r)
		if err != nil {
			if opts.SkipBadOptions {
				opts.skip("%v", err)
				continue
			}
			return nil, err.Error()
		}
		// A time above the ceiling must not raise the scope's limit past it, or the whole scope is refused.
		if res.LeaseTime != dhcpserver.InfiniteLease && time.Duration(res.LeaseTime) <= dhcpserver.LeaseCeiling {
			out.MaxLease = max(out.MaxLease, res.LeaseTime)
		}
		out.Reservations = append(out.Reservations, res)
	}
	if opts.SkipBadOptions {
		for _, why := range out.DropBadReservations() {
			opts.skip("%s", why)
		}
	}
	check := dhcpserver.Config{Scopes: []dhcpserver.Scope{*out}}
	if err := check.Validate(); err != nil {
		return nil, err.Error()
	}
	return &check.Scopes[0], ""
}

func convertReservation(r config.Reservation) (dhcpserver.Reservation, error) {
	ip, err := netip.ParseAddr(r.IP)
	if err != nil {
		return dhcpserver.Reservation{}, fmt.Errorf("reservation %q has no valid address", r.IP)
	}
	res := dhcpserver.Reservation{MAC: r.MAC, ClientID: r.ClientID, IP: ip}
	if r.LeaseTime != "" {
		d, err := ParseLeaseTime(r.LeaseTime)
		if err != nil {
			return dhcpserver.Reservation{}, fmt.Errorf("reservation %q: %w", r.IP, err)
		}
		res.LeaseTime = dhcpserver.Duration(d)
	}
	return res, nil
}

func leaseWithinLimits(d time.Duration) bool {
	return d == time.Duration(dhcpserver.InfiniteLease) || d >= dhcpserver.DefaultMinLease && d <= dhcpserver.LeaseCeiling
}

// floodInputs returns the scope's lease time in seconds and pool size for the relay's flood report; 0 where
// unknown (infinite lease, incomplete scope).
func floodInputs(cluster config.Cluster, name string) (int, int) {
	ans, ok := dhcpcentralrender.ScopeAnswer(cluster, name)
	if !ok {
		return 0, 0
	}
	secs := 0
	if d, err := ParseLeaseTime(ans.LeaseTime); err == nil && d != time.Duration(dhcpserver.InfiniteLease) {
		secs = int(d / time.Second)
	}
	pool := 0
	start, err1 := netip.ParseAddr(ans.RangeStart)
	end, err2 := netip.ParseAddr(ans.RangeEnd)
	if err1 == nil && err2 == nil && start.Is4() && end.Is4() {
		a, b := start.As4(), end.As4()
		s, e := binary.BigEndian.Uint32(a[:]), binary.BigEndian.Uint32(b[:])
		if e >= s {
			pool = int(min(e-s+1, 1<<24))
		}
	}
	return secs, pool
}

// ParseLeaseTime reads dnsmasq's lease time syntax: seconds, or a number with s, m, h, d or w.
func ParseLeaseTime(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "infinite" {
		return time.Duration(dhcpserver.InfiniteLease), nil
	}
	if s == "" {
		return 0, errors.New("an empty lease time is not supported by the local server")
	}
	unit := time.Second
	switch s[len(s)-1] {
	case 's':
		s = s[:len(s)-1]
	case 'm':
		unit, s = time.Minute, s[:len(s)-1]
	case 'h':
		unit, s = time.Hour, s[:len(s)-1]
	case 'd':
		unit, s = 24*time.Hour, s[:len(s)-1]
	case 'w':
		unit, s = 7*24*time.Hour, s[:len(s)-1]
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("lease time %q is not understood by the local server", s)
	}
	return time.Duration(n) * unit, nil
}

// addOptions puts the scope's dhcp-option lines into out the way dnsmasq applies them: a later line replaces an
// earlier one for the same clients, sub-options of one option are sent together, and a line for every client
// replaces the server's own router or DNS servers.
func addOptions(out *dhcpserver.Scope, lines []string, env optEnv, skipBad bool) string {
	type key struct {
		code         uint8
		class, known string
	}
	set := map[key]parsedOpt{}
	var order []key
	for _, line := range lines {
		p, err := parseDnsmasqOption(line, env)
		if err != nil && skipBad {
			continue
		}
		if err != nil {
			return fmt.Sprintf("DHCP option %q: %v", line, err)
		}
		if p.skip {
			continue
		}
		k := key{p.code, p.class, p.known}
		prev, seen := set[k]
		if !seen {
			order = append(order, k)
		}
		if p.sub && prev.sub {
			p.val = append(prev.val, p.val...)
		}
		set[k] = p
	}
	for _, k := range order {
		p := set[k]
		if k.class == "" && k.known == "" {
			switch k.code {
			case 3:
				out.Routers = nil
			case 6:
				out.DNSServers = nil
			}
			if p.suppress {
				continue
			}
		}
		val := p.val
		if p.sub && k.code != 125 {
			val = append(val, 0xff)
		}
		out.Options = append(out.Options, dhcpserver.ExtraOption{Code: k.code, Hex: hex.EncodeToString(val),
			VendorClass: k.class, Known: k.known, Suppress: p.suppress})
	}
	return ""
}
