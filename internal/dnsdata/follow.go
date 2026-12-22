// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsdata

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/dnsanswer"
)

// DeviceLease is one lease of a device, held or ended.
type DeviceLease struct {
	MAC string
	IP  netip.Addr
	// At is when the lease was last acknowledged (its start once it ended), in milliseconds.
	At   int64
	Held bool
}

func (l DeviceLease) newerThan(o DeviceLease) bool {
	if l.Held != o.Held {
		return l.Held
	}
	if l.At != o.At {
		return l.At > o.At
	}
	return l.IP.Compare(o.IP) > 0
}

type device struct {
	scopes []string
	names  []string
	only   netip.Addr
}

func (d *device) addName(n string) {
	if name, err := dnsanswer.CanonicalName(n); err == nil && !slices.Contains(d.names, name) {
		d.names = append(d.names, name)
	}
}

type followed struct {
	mac, scope string
	names      []string
	only       netip.Addr
}

// NamePlan is what only the configuration and the shelf decide, so it is built once per change of either.
type NamePlan struct {
	fixed  []ReservedName
	moving []followed
	index  map[string]int
	suffix string
}

// PlanNames is ReservedNames with the devices whose names follow them: a device reserved in several scopes, or with
// extra names on its shelf entry. A name without a dot is also published under domain.
func PlanNames(c *config.Cluster, shelf []config.Reservation, domain string) *NamePlan {
	p := &NamePlan{index: map[string]int{}}
	if s, err := dnsanswer.CanonicalName(domain); err == nil && s != "." {
		p.suffix = s
	}
	first := map[string]string{}
	several := map[string]*device{}
	add := func(mac string) *device {
		d := several[mac]
		if d == nil {
			d = &device{}
			several[mac] = d
		}
		return d
	}
	scopes := slices.Sorted(maps.Keys(c.Scopes))
	for _, s := range scopes {
		for _, r := range c.Scopes[s].Reservations {
			mac := strings.ToLower(r.MAC)
			if old, ok := first[mac]; !ok {
				first[mac] = s
			} else if old != s {
				add(mac)
			}
		}
	}
	for _, r := range shelf {
		if len(r.Names) > 0 {
			add(strings.ToLower(r.MAC))
		}
	}

	for _, s := range scopes {
		for _, r := range c.Scopes[s].Reservations {
			ip, err := netip.ParseAddr(r.IP)
			var d *device
			if len(several) > 0 {
				d = several[strings.ToLower(r.MAC)]
			}
			if d == nil {
				if err != nil {
					continue
				}
				for _, n := range r.DNSNames() {
					if name, err := dnsanswer.CanonicalName(n); err == nil {
						p.fixed = append(p.fixed, ReservedName{Name: name, IP: ip.Unmap(), Scope: s})
					}
				}
				continue
			}
			if !slices.Contains(d.scopes, s) {
				d.scopes = append(d.scopes, s)
			}
			for _, n := range r.DNSNames() {
				d.addName(n)
			}
			if err == nil {
				d.only = ip.Unmap()
			}
		}
	}
	for _, r := range shelf {
		if len(r.Names) > 0 {
			d := several[strings.ToLower(r.MAC)]
			for _, n := range r.Names {
				d.addName(n)
			}
		}
	}
	for _, mac := range slices.Sorted(maps.Keys(several)) {
		d := several[mac]
		f := followed{mac: mac, names: d.names}
		if len(d.scopes) > 0 {
			f.scope = d.scopes[0]
		}
		if len(d.scopes) == 1 {
			f.only = d.only
		}
		p.index[mac] = len(p.moving)
		p.moving = append(p.moving, f)
	}
	p.fixed = p.withDomain(p.fixed)
	return p
}

func (p *NamePlan) withDomain(names []ReservedName) []ReservedName {
	if p.suffix == "" {
		return names
	}
	for _, n := range names[:len(names):len(names)] {
		if strings.Contains(n.Name, ".") {
			continue
		}
		if full, err := dnsanswer.CanonicalName(n.Name + "." + p.suffix); err == nil {
			n.Name, n.Derived = full, true
			names = append(names, n)
		}
	}
	return names
}

// Resolve adds the moving names: each device answers with the address of its newest lease (held before ended),
// without any lease with its reservation if it has exactly one. leases is only called when a device moves.
// The result must not be changed.
func (p *NamePlan) Resolve(leases func() []DeviceLease) []ReservedName {
	if len(p.moving) == 0 {
		return p.fixed
	}
	newest := make([]DeviceLease, len(p.moving))
	have := make([]bool, len(p.moving))
	for _, l := range leases() {
		if i, ok := p.index[strings.ToLower(l.MAC)]; ok && (!have[i] || l.newerThan(newest[i])) {
			newest[i], have[i] = l, true
		}
	}
	var moving []ReservedName
	for i, f := range p.moving {
		ip := f.only
		if have[i] {
			ip = newest[i].IP.Unmap()
		}
		if !ip.IsValid() {
			continue
		}
		for _, n := range f.names {
			moving = append(moving, ReservedName{Name: n, IP: ip, Scope: f.scope, Follows: true})
		}
	}
	return append(p.fixed[:len(p.fixed):len(p.fixed)], p.withDomain(moving)...)
}
