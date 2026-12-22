// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"net"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/dnsstore"
	"dnshived/internal/leasesync"
	"dnshived/internal/loglevel"
)

const (
	leaseFeedEvery  = 2 * time.Second
	leaseFeedForced = time.Minute
)

// feedAgentLoop hands the store's active leases to the agent (DNS names, dnsmasq's hosts file) when the store
// changed, at most every two seconds, and every minute for expiries.
func (l *leaseRuntime) feedAgentLoop(ctx context.Context) {
	if l.ag == nil {
		return
	}
	t := time.NewTicker(leaseFeedEvery)
	defer t.Stop()
	var rev uint64
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			v := l.store.View()
			if v.Rev() == rev && now.Sub(last) < leaseFeedForced {
				continue
			}
			rev, last = v.Rev(), now
			l.ag.SetStoreDHCPLeases(activeStoreLeases(v, now))
			l.releaseMoved(v, now)
		}
	}
}

// activeStoreLeases are the store's leases still held at now, as the agent's lease entries (expiry 0 = never).
func activeStoreLeases(v *dnsstore.View, now time.Time) []leasesync.SyncedLease {
	ms := now.UnixMilli()
	var out []leasesync.SyncedLease
	v.Range(dhcpserver.RowLease, func(_ dnsstore.ID, _ uint64, body []byte) bool {
		l, err := dhcpserver.DecodeLease(body)
		if err != nil || !l.Held(ms) || len(l.HWAddr) != 6 {
			return true
		}
		e := leasesync.SyncedLease{MAC: net.HardwareAddr(l.HWAddr).String(), IP: net.IP(l.IP[:]).String(), Hostname: l.Hostname,
			LeasedAt: l.Start / 1000}
		if l.Expiry != dhcpserver.NeverExpires {
			e.ExpiresAt = l.Expiry / 1000
		}
		out = append(out, e)
		return true
	})
	return out
}

// releaseMoved runs on the leading core only, so one core decides.
func (l *leaseRuntime) releaseMoved(v *dnsstore.View, now time.Time) {
	cfg := currentConfig.Load()
	if cfg == nil || l.node.Role() != dnsrepl.Leader {
		return
	}
	writes := movedLeases(cfg, v, now.UnixMilli())
	if len(writes) == 0 {
		return
	}
	if _, err := l.gateAndCommit(writes); err != nil {
		loglevel.Warnf("[LEASESTORE:ERROR] release the leases of moved devices: %v", err)
	}
}
