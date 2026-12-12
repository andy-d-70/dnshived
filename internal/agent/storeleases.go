// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"slices"
	"sort"
	"strings"

	"dnshived/internal/leasesync"
	"dnshived/internal/loglevel"
)

// SetStoreDHCPLeases replaces the leases taken from the replicated lease store and, when they changed, rewrites
// the central DHCP hosts file and the DNS dynamic hosts file (each reloads only on a content change). Leases of
// MACs with a real reservation are left out, as for dnsmasq's own lease events.
func (a *Agent) SetStoreDHCPLeases(leases []leasesync.SyncedLease) {
	keep := make([]leasesync.SyncedLease, 0, len(leases))
	for _, l := range leases {
		if !a.macHasRealReservation(l.MAC) {
			keep = append(keep, l)
		}
	}
	sort.Slice(keep, func(i, j int) bool { return keep[i].MAC < keep[j].MAC })
	a.storeLeasesMu.Lock()
	changed := !slices.Equal(a.storeDHCPLeases, keep)
	a.storeDHCPLeases = keep
	a.storeLeasesMu.Unlock()
	if !changed {
		return
	}
	if _, _, err := a.applyCoreDHCPHostsFile(); err != nil {
		loglevel.Warnf("[AGENT:ERROR] apply central DHCP hosts file: %v", err)
	}
	if _, _, err := a.applyCoreDNSDynamicHostsFile(); err != nil {
		loglevel.Warnf("[AGENT:ERROR] apply central DNS dynamic hosts file: %v", err)
	}
}

// dhcpLeaseViews returns dnsmasq's local and peer leases with the store's leases folded into the peer list: per
// MAC the lease that runs longer wins (expiry 0 = infinite), so a stale dnsmasq entry never hides the current
// lease of the cluster's own server.
func (a *Agent) dhcpLeaseViews() (local, peer []leasesync.SyncedLease) {
	local, peer = a.localDHCPLeases.Snapshot(), a.peerDHCPLeases.Snapshot()
	a.storeLeasesMu.Lock()
	store := slices.Clone(a.storeDHCPLeases)
	a.storeLeasesMu.Unlock()
	if len(store) == 0 {
		return local, peer
	}
	byMAC := make(map[string]leasesync.SyncedLease, len(store))
	for _, l := range store {
		byMAC[strings.ToLower(l.MAC)] = l
	}
	keepOld := func(in []leasesync.SyncedLease) []leasesync.SyncedLease {
		out := in[:0:0]
		for _, l := range in {
			key := strings.ToLower(l.MAC)
			if s, ok := byMAC[key]; ok {
				if !runsLonger(l.ExpiresAt, s.ExpiresAt) {
					continue
				}
				delete(byMAC, key)
			}
			out = append(out, l)
		}
		return out
	}
	local, peer = keepOld(local), keepOld(peer)
	for _, l := range store {
		if _, ok := byMAC[strings.ToLower(l.MAC)]; ok {
			peer = append(peer, l)
		}
	}
	return local, peer
}

func runsLonger(a, b int64) bool {
	switch {
	case a == 0:
		return b != 0
	case b == 0:
		return false
	}
	return a > b
}

// DHCPLeaseNames is every known DHCP lease for DNS names: dnsmasq's (local and peers) and the replicated store's,
// one per MAC.
func (a *Agent) DHCPLeaseNames() []leasesync.SyncedLease {
	local, peer := a.dhcpLeaseViews()
	merged := make(map[string]leasesync.SyncedLease, len(local)+len(peer))
	for _, l := range peer {
		merged[strings.ToLower(l.MAC)] = l
	}
	for _, l := range local {
		merged[strings.ToLower(l.MAC)] = l
	}
	out := make([]leasesync.SyncedLease, 0, len(merged))
	for _, l := range merged {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}
