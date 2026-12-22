// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
	"dnshived/internal/loglevel"
)

// movedLeases releases, for a device reserved in several scopes, its held leases on reserved addresses that are older
// than its newest one: the device is on another network now. Each write is based on the row it was decided from.
func movedLeases(cfg *config.Cluster, v *dnsstore.View, ms int64) []dhcpserver.OutboxOp {
	type heldRow struct {
		id    dnsstore.ID
		rev   uint64
		at    int64
		lease dhcpserver.Lease
	}
	held := map[string][]heldRow{}
	v.Range(dhcpserver.RowLease, func(id dnsstore.ID, rev uint64, body []byte) bool {
		l, err := dhcpserver.DecodeLease(body)
		if err != nil || !l.Held(ms) || len(l.HWAddr) != 6 {
			return true
		}
		mac := net.HardwareAddr(l.HWAddr).String()
		at := l.Start
		if l.Expiry != dhcpserver.NeverExpires {
			at = l.Expiry - int64(l.LeaseSecs)*1000
		}
		held[mac] = append(held[mac], heldRow{id: id, rev: rev, at: at, lease: l})
		return true
	})
	maps.DeleteFunc(held, func(_ string, rows []heldRow) bool { return len(rows) < 2 })
	if len(held) == 0 {
		return nil
	}
	reserved := map[string]map[string]netip.Addr{}
	for scope, sc := range cfg.Scopes {
		for _, r := range sc.Reservations {
			mac := strings.ToLower(r.MAC)
			if held[mac] == nil {
				continue
			}
			if ip, err := netip.ParseAddr(r.IP); err == nil {
				if reserved[mac] == nil {
					reserved[mac] = map[string]netip.Addr{}
				}
				reserved[mac][scope] = ip
			}
		}
	}
	var out []dhcpserver.OutboxOp
	for mac, rows := range held {
		rows = slices.DeleteFunc(rows, func(r heldRow) bool { return reserved[mac][r.lease.Scope] != netip.AddrFrom4(r.lease.IP) })
		if len(reserved[mac]) < 2 || len(rows) < 2 {
			continue
		}
		newest := slices.MaxFunc(rows, func(a, b heldRow) int { return int(min(max(a.at-b.at, -1), 1)) })
		for _, r := range rows {
			if r.lease.Scope == newest.lease.Scope || r.at >= newest.at {
				continue
			}
			l := r.lease
			l.State, l.Expiry = dhcpserver.StateReleased, ms
			out = append(out, dhcpserver.OutboxOp{Type: dhcpserver.RowLease, ID: r.id, Body: l.Encode(), Base: r.rev})
			loglevel.Infof("[LEASESTORE:MOVED] scope %s: releasing the lease of %s, the device is in scope %s now", l.Scope, mac, newest.lease.Scope)
		}
	}
	return out
}
