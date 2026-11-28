// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcpcentralrender"
	"dnshived/internal/dhcplease"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

const heldLeasesForced = time.Minute

// heldCache keeps the store's held leases in dnsmasq's lease shape, rebuilt when the store changed or a
// minute passed.
type heldCache struct {
	mu     sync.Mutex
	rev    uint64
	at     time.Time
	leases []dhcplease.Lease
}

func (l *leaseRuntime) heldLeases(now time.Time) []dhcplease.Lease {
	c := &l.held
	c.mu.Lock()
	defer c.mu.Unlock()
	v := l.store.View()
	if c.at.IsZero() || v.Rev() != c.rev || now.Sub(c.at) >= heldLeasesForced {
		c.rev, c.at, c.leases = v.Rev(), now, storeHeldLeases(v, now)
	}
	return c.leases
}

func storeHeldLeases(v *dnsstore.View, now time.Time) []dhcplease.Lease {
	ms := now.UnixMilli()
	var out []dhcplease.Lease
	v.Range(dhcpserver.RowLease, func(_ dnsstore.ID, _ uint64, body []byte) bool {
		le, err := dhcpserver.DecodeLease(body)
		if err != nil || !le.Held(ms) || len(le.HWAddr) != 6 {
			return true
		}
		out = append(out, asDnsmasqLease(le))
		return true
	})
	return out
}

// asDnsmasqLease shows a store lease like a line of dnsmasq's lease file; the client id appears only when the
// client sent one (a key that is not hardware type 1 + MAC).
func asDnsmasqLease(le dhcpserver.Lease) dhcplease.Lease {
	mac := net.HardwareAddr(le.HWAddr)
	out := dhcplease.Lease{MAC: mac.String(), IP: net.IP(le.IP[:]).String(), Hostname: le.Hostname}
	if le.Expiry == dhcpserver.NeverExpires {
		out.NeverExpires = true
	} else {
		out.Expiry = time.UnixMilli(le.Expiry)
	}
	if le.ClientKey != string(append([]byte{1}, mac...)) {
		h := hex.EncodeToString([]byte(le.ClientKey))
		var parts []string
		for i := 0; i+1 < len(h); i += 2 {
			parts = append(parts, h[i:i+2])
		}
		out.ClientID = strings.Join(parts, ":")
	}
	return out
}

// currentLeases is this core's dnsmasq leases plus the replicated store's held leases, one per address: the
// longer lease wins, the store on a tie.
func currentLeases(cfg *config.Cluster, now time.Time) ([]dhcplease.Lease, error) {
	file, err := dhcplease.ParseFile(filepath.Join(dataDir(cfg), dhcpcentralrender.CoreDHCPLeaseFileName))
	if err != nil {
		return nil, err
	}
	rt := leaseStore.Load()
	if rt == nil {
		return file, nil
	}
	return mergeLeaseLists(file, rt.heldLeases(now)), nil
}

func mergeLeaseLists(file, store []dhcplease.Lease) []dhcplease.Lease {
	if len(store) == 0 {
		return file
	}
	byIP := make(map[string]int, len(file)+len(store))
	out := make([]dhcplease.Lease, 0, len(file)+len(store))
	for _, l := range store {
		byIP[l.IP] = len(out)
		out = append(out, l)
	}
	for _, l := range file {
		if i, ok := byIP[l.IP]; ok {
			if leaseLonger(l, out[i]) {
				out[i] = l
			}
			continue
		}
		byIP[l.IP] = len(out)
		out = append(out, l)
	}
	return out
}

func leaseLonger(a, b dhcplease.Lease) bool {
	switch {
	case a.NeverExpires:
		return !b.NeverExpires
	case b.NeverExpires:
		return false
	}
	return a.Expiry.After(b.Expiry)
}

// releaseStoreLease marks the store's lease of ip in scope released when mac holds it; false when the store has
// no such lease. The row keeps its content, as with a client's own DHCPRELEASE.
func (l *leaseRuntime) releaseStoreLease(scope, mac, ip string, now time.Time) (bool, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return false, errors.New("ip must be IPv4")
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return false, err
	}
	id := dhcpserver.LeaseRowID(scope, addr.As4())
	body, rev, ok := l.store.View().Get(dhcpserver.RowLease, id)
	if !ok {
		return false, nil
	}
	le, err := dhcpserver.DecodeLease(body)
	if err != nil || !le.Held(now.UnixMilli()) || !strings.EqualFold(net.HardwareAddr(le.HWAddr).String(), hw.String()) {
		return false, nil
	}
	le.State, le.Expiry = dhcpserver.StateReleased, now.UnixMilli()
	ans, err := l.propose([]dhcpserver.OutboxOp{{Type: dhcpserver.RowLease, ID: id, Body: le.Encode(), Base: rev}})
	if err != nil {
		return false, err
	}
	if len(ans.Accepted) != 1 {
		return false, errors.New("the cluster refused the release")
	}
	return true, nil
}
