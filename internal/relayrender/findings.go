// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/dhcpcentralrender"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsrelayrender"
)

const (
	FindingReservation = "reservation"
	FindingLeaseTime   = "lease_time"
	FindingClientDNS   = "client_dns"
	FindingOption      = "option"
	FindingUpstream    = "upstream"
)

// Finding is one stored entry the cluster's own servers cannot use as written.
type Finding struct {
	Kind string
	// Scope is empty for a value of the whole cluster.
	Scope string
	// Value is the stored text: the address of a reservation, a lease time, a server or an option line.
	Value string
	// Index is the position of a reservation in its scope.
	Index       int
	Reservation config.Reservation
	Reason      string
	Effect      string
}

// NotServed reports whether the entry is left out, rather than replaced by a default.
func (f Finding) NotServed() bool { return f.Kind == FindingReservation || f.Kind == FindingOption }

// Entry names the item for a list.
func (f Finding) Entry() string {
	switch f.Kind {
	case FindingReservation:
		who := f.Reservation.MAC
		if who == "" {
			who = f.Reservation.ClientID
		}
		return fmt.Sprintf("reservation %s · %s", who, f.Value)
	case FindingLeaseTime:
		return fmt.Sprintf("lease time %q", f.Value)
	case FindingClientDNS:
		return fmt.Sprintf("client DNS server %q", f.Value)
	case FindingOption:
		return fmt.Sprintf("DHCP option %q", f.Value)
	default:
		return fmt.Sprintf("upstream DNS %q", f.Value)
	}
}

// ID names the entry by its content, so it survives the removal of another one and changes when the entry does.
func (f Finding) ID() string {
	r := f.Reservation
	sum := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %q %q %q %q %q %q %q %q", f.Kind, f.Scope, f.Value, f.Reason,
		r.ID, r.MAC, r.ClientID, r.IP, r.Hostname, r.LeaseTime, r.Names))
	return hex.EncodeToString(sum[:12])
}

// Findings lists every entry that is left out or replaced by a default where the cluster's own servers answer.
func Findings(cluster config.Cluster) []Finding {
	var out []Finding
	defaultsSeen := false
	for _, name := range slices.Sorted(maps.Keys(cluster.Scopes)) {
		sc := cluster.Scopes[name]
		if !cluster.OwnDHCP(sc) {
			continue
		}
		// node_ip is each core's own and plays no part in what is checked here.
		if sc.NodeIP == "" {
			sc.NodeIP = sc.VIP
		}
		one := cluster
		one.Scopes = map[string]config.ScopeConfig{name: sc}
		ans, ok := dhcpcentralrender.ScopeAnswer(one, name)
		if !ok {
			continue
		}
		if d, err := ParseLeaseTime(ans.LeaseTime); err != nil || !leaseWithinLimits(d) {
			out = append(out, Finding{Kind: FindingLeaseTime, Scope: name, Value: ans.LeaseTime,
				Reason: "The lease time cannot be used.", Effect: "The default lease time is used."})
		}
		for _, d := range strings.Split(ans.DNSServers, ",") {
			d = strings.TrimSpace(d)
			if _, err := netip.ParseAddr(d); d != "" && err != nil {
				out = append(out, Finding{Kind: FindingClientDNS, Scope: name, Value: d,
					Reason: "It is not an IP address.", Effect: "Clients are not given this server."})
			}
		}
		fromDefaults := len(sc.DHCPOptions) == 0
		if !fromDefaults || !defaultsSeen {
			owner := name
			if fromDefaults {
				owner, defaultsSeen = "", true
			}
			for _, line := range ans.Options {
				if err := CheckDHCPOption(line, name); err != nil {
					out = append(out, Finding{Kind: FindingOption, Scope: owner, Value: line,
						Reason: err.Error(), Effect: "The option is not sent."})
				}
			}
		}
		out = append(out, reservationFindings(name, sc)...)
	}
	if cluster.OwnServers && cluster.ScopeDefaults != nil {
		for _, s := range cluster.ScopeDefaults.Upstream {
			if t := strings.TrimSpace(s); !dnsrelayrender.ValidServer(t) {
				out = append(out, Finding{Kind: FindingUpstream, Value: s,
					Reason: "The DNS server cannot use this value.", Effect: "The other upstream servers are used."})
			}
		}
	}
	return out
}

func reservationFindings(name string, sc config.ScopeConfig) []Finding {
	vip, err := netip.ParsePrefix(sc.VIP)
	if err != nil {
		return nil
	}
	check := dhcpserver.Scope{
		Subnet: vip.Masked(), MinLease: dhcpserver.Duration(dhcpserver.DefaultMinLease),
		MaxLease: dhcpserver.Duration(dhcpserver.LeaseCeiling),
	}
	bad := map[int]error{}
	var at []int
	for i, r := range sc.Reservations {
		res, err := convertReservation(r)
		if err != nil {
			bad[i] = err
			continue
		}
		check.Reservations = append(check.Reservations, res)
		at = append(at, i)
	}
	for i, err := range check.BadReservations() {
		bad[at[i]] = err
	}
	var out []Finding
	for _, i := range slices.Sorted(maps.Keys(bad)) {
		effect := "This device gets an address from the pool."
		if strings.Contains(bad[i].Error(), "reserved twice") {
			effect = "The first stored one is served; this one is left out."
		}
		out = append(out, Finding{Kind: FindingReservation, Scope: name, Index: i, Value: sc.Reservations[i].IP,
			Reservation: sc.Reservations[i], Reason: bad[i].Error(), Effect: effect})
	}
	return out
}

// NewFindings are those of next that live does not have.
func NewFindings(live, next config.Cluster) []Finding {
	had := map[string]int{}
	key := func(f Finding) string { return f.Kind + "\x00" + f.Scope + "\x00" + f.Entry() + "\x00" + f.Reason }
	for _, f := range Findings(live) {
		had[key(f)]++
	}
	var out []Finding
	for _, f := range Findings(next) {
		if had[key(f)] > 0 {
			had[key(f)]--
			continue
		}
		out = append(out, f)
	}
	return out
}
