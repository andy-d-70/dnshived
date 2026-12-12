// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// DataConflict is data that would break serving: dnsmasq refuses to start on some of it, and our DHCP server
// does not take a scope with some of it. A configuration that holds one already still loads; NewConflicts lets a
// change be refused that adds one.
type DataConflict struct {
	Key string
	// Size is how many entries collide, so that a partial repair counts as no worse.
	Size    int
	Message string
}

func dnsName(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

type nameUse struct {
	entries, cnames int
	target          string
}

func (c *Cluster) nameUses() map[string]*nameUse {
	uses := map[string]*nameUse{}
	add := func(name, typ, value string) {
		key := dnsName(name)
		if key == "" {
			return
		}
		u := uses[key]
		if u == nil {
			u = &nameUse{}
			uses[key] = u
		}
		u.entries++
		if strings.EqualFold(typ, "CNAME") {
			u.cnames++
			u.target = dnsName(value)
		}
	}
	for _, r := range c.GlobalDNSRecords {
		add(r.Name, r.Type, r.Value)
	}
	for _, sc := range c.Scopes {
		for _, r := range sc.DNSRecords {
			add(r.Name, r.Type, r.Value)
		}
		for _, r := range sc.Reservations {
			for _, n := range r.DNSNames() {
				add(n, "A", r.IP)
			}
		}
	}
	// Disabled records count too, so that enabling one can never break the zone.
	for _, d := range c.LocalDomains {
		for i := range d.Records {
			r := d.ExpandedRecord(i)
			add(r.Name, r.Type, r.Value)
		}
	}
	return uses
}

func dnsConflicts(uses map[string]*nameUse) []DataConflict {
	var out []DataConflict
	for name, u := range uses {
		if u.cnames > 0 && u.entries > 1 {
			out = append(out, DataConflict{"dns " + name, u.entries, fmt.Sprintf("%s has a CNAME and %d records: a name with a CNAME may hold nothing else", name, u.entries)})
		}
	}
	// A loop is reported once, under its first name.
	done := map[string]bool{}
	for start, u := range uses {
		if u.cnames == 0 || done[start] {
			continue
		}
		at := map[string]int{}
		var path []string
		for name := start; !done[name]; {
			if i, seen := at[name]; seen {
				loop := path[i:]
				out = append(out, DataConflict{"dns loop " + slices.Min(loop), len(loop), "CNAME loop: " + strings.Join(loop, " -> ") + " -> " + name})
				break
			}
			next := uses[name]
			if next == nil || next.cnames == 0 {
				break
			}
			at[name] = len(path)
			path = append(path, name)
			name = next.target
		}
		for _, name := range path {
			done[name] = true
		}
	}
	return out
}

func reservationConflicts(scope string, sc ScopeConfig) []DataConflict {
	var out []DataConflict
	vip, vipErr := netip.ParsePrefix(sc.VIP)
	count := map[netip.Addr]int{}
	for _, r := range sc.Reservations {
		ip, err := netip.ParseAddr(strings.TrimSpace(r.IP))
		if err != nil {
			continue
		}
		count[ip]++
		if vipErr != nil || !ip.Is4() || count[ip] > 1 {
			continue
		}
		why := ""
		switch network := vip.Masked(); {
		case !network.Contains(ip):
			why = "is outside the scope network " + network.String()
		case vip.Bits() < 31 && ip == network.Addr():
			why = "is the network address"
		case vip.Bits() < 31 && ip == broadcast4(network):
			why = "is the broadcast address"
		case ip == vip.Addr():
			why = "is the scope's own address"
		}
		if why != "" {
			out = append(out, DataConflict{"address " + scope + " " + ip.String(), 1, fmt.Sprintf("scope %s: reserved address %s %s", scope, ip, why)})
		}
	}
	for ip, n := range count {
		if n > 1 {
			out = append(out, DataConflict{"reserved " + scope + " " + ip.String(), n, fmt.Sprintf("scope %s: address %s is reserved %d times", scope, ip, n)})
		}
	}
	return out
}

func broadcast4(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	for bit := p.Bits(); bit < 32; bit++ {
		a[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(a)
}

// DataConflicts lists every conflict of the live scopes, records and domains, sorted by key.
func (c *Cluster) DataConflicts() []DataConflict {
	out := dnsConflicts(c.nameUses())
	for name, sc := range c.Scopes {
		out = append(out, reservationConflicts(name, sc)...)
	}
	slices.SortFunc(out, func(a, b DataConflict) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// NewConflicts lists the conflicts next has that live does not, or that got bigger.
func NewConflicts(live, next *Cluster) []DataConflict {
	had := map[string]int{}
	if live != nil {
		for _, x := range live.DataConflicts() {
			had[x.Key] = x.Size
		}
	}
	return slices.DeleteFunc(next.DataConflicts(), func(x DataConflict) bool { return x.Size <= had[x.Key] })
}

// SuppressedDNSRecords are the disabled domain records that no enabled entry also states. Whatever else holds the
// records (the DNS store) must not answer these; an enabled twin in another list keeps its answer.
func (c *Cluster) SuppressedDNSRecords() []DNSRecord {
	key := func(r DNSRecord) DNSRecord {
		r.Name, r.Type, r.TTL, r.ProbeDisabled = dnsName(r.Name), strings.ToUpper(r.Type), 0, false
		if r.Type == "CNAME" || r.Type == "PTR" {
			r.Value = dnsName(r.Value)
		}
		r.Target = dnsName(r.Target)
		return r
	}
	answered := map[DNSRecord]bool{}
	lists := [][]DNSRecord{c.GlobalDNSRecords, ExpandedLocalDomainRecords(c.LocalDomains)}
	for _, sc := range c.Scopes {
		lists = append(lists, sc.DNSRecords)
	}
	for _, list := range lists {
		for _, r := range list {
			answered[key(r)] = true
		}
	}
	return slices.DeleteFunc(DisabledLocalDomainRecords(c.LocalDomains), func(r DNSRecord) bool { return answered[key(r)] })
}
