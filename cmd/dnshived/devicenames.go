// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/devices"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsdata"
	"dnshived/internal/dnsstore"
	"dnshived/internal/loglevel"
)

var shelfRowCache struct {
	sync.Mutex
	rev     uint64
	entries []config.Reservation
}

// currentShelf is the shelf wherever this cluster keeps it: the device rows once they hold it, else the configuration.
func currentShelf(cfg *config.Cluster) []config.Reservation {
	j := cfgJournal.Load()
	if j == nil {
		return cfg.Shelf()
	}
	v := j.store.View()
	moved, err := devices.Moved(v)
	if err != nil || !moved {
		return cfg.Shelf()
	}
	shelfRowCache.Lock()
	defer shelfRowCache.Unlock()
	if shelfRowCache.rev != v.Rev() {
		list, err := devices.List(v)
		if err != nil {
			loglevel.Warnf("[DNSSTORE:ERROR] read the shelf: %v", err)
			return shelfRowCache.entries
		}
		shelfRowCache.rev, shelfRowCache.entries = v.Rev(), devices.Reservations(list)
	}
	return shelfRowCache.entries
}

var namePlanCache struct {
	sync.Mutex
	cfg    *config.Cluster
	rev    uint64
	domain string
	plan   *dnsdata.NamePlan
}

// namePlan is rebuilt when the configuration or, on a database cluster, its rows changed.
func namePlan(cfg *config.Cluster, domain string) *dnsdata.NamePlan {
	var rev uint64
	if j := cfgJournal.Load(); j != nil {
		rev = j.store.View().Rev()
	}
	namePlanCache.Lock()
	defer namePlanCache.Unlock()
	if namePlanCache.plan == nil || namePlanCache.cfg != cfg || namePlanCache.rev != rev || namePlanCache.domain != domain {
		namePlanCache.cfg, namePlanCache.rev, namePlanCache.domain = cfg, rev, domain
		namePlanCache.plan = dnsdata.PlanNames(cfg, currentShelf(cfg), domain)
	}
	return namePlanCache.plan
}

// deviceLeases are the replicated lease rows, held and ended. An ended lease counts until its address is leased again.
func deviceLeases() []dnsdata.DeviceLease {
	l := leaseStore.Load()
	if l == nil {
		return nil
	}
	return leasesOfDevices(l.store.View(), time.Now().UnixMilli())
}

func leasesOfDevices(v *dnsstore.View, ms int64) []dnsdata.DeviceLease {
	var out []dnsdata.DeviceLease
	v.Range(dhcpserver.RowLease, func(_ dnsstore.ID, _ uint64, body []byte) bool {
		l, err := dhcpserver.DecodeLease(body)
		if err != nil || len(l.HWAddr) != 6 || l.State == dhcpserver.StateDeclined {
			return true
		}
		d := dnsdata.DeviceLease{MAC: net.HardwareAddr(l.HWAddr).String(), IP: netip.AddrFrom4(l.IP), At: l.Start, Held: l.Held(ms)}
		if d.Held && l.Expiry != dhcpserver.NeverExpires {
			d.At = l.Expiry - int64(l.LeaseSecs)*1000
		}
		out = append(out, d)
		return true
	})
	return out
}
