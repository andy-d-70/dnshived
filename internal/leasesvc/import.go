// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package leasesvc

import (
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"dnshived/internal/dhcplease"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

// ImportScope is what the dnsmasq import needs of a scope.
type ImportScope struct {
	Name   string
	Subnet netip.Prefix
	// Lease is the scope's lease time; dhcpserver.InfiniteLease or 0 when unknown.
	Lease time.Duration
}

// ImportStats counts what one import pass did with dnsmasq's leases.
type ImportStats struct {
	New         int `json:"new"`
	Extended    int `json:"extended"`
	Replaced    int `json:"replaced_expired"`
	Conflicts   int `json:"conflicts"`
	Current     int `json:"already_current"`
	Expired     int `json:"expired"`
	NoScope     int `json:"no_scope"`
	Unsupported int `json:"unsupported"`
}

// Writes reports whether the pass has anything to commit.
func (s ImportStats) Writes() bool { return s.New+s.Extended+s.Replaced+s.Conflicts > 0 }

// ImportWrites turns dnsmasq leases into lease writes against the committed view v. It never deletes and never
// shortens a lease: a row is written when it is absent, when the same client's dnsmasq lease runs longer, or when
// another client's lease there has expired (its content goes into the history first). A lease that would replace
// another client's active one is submitted once, so the gate keeps it as a conflict row.
func ImportWrites(v *dnsstore.View, leases []dhcplease.Lease, scopes []ImportScope, now time.Time) ([]dhcpserver.OutboxOp, ImportStats) {
	var st ImportStats
	var out []dhcpserver.OutboxOp
	nowMs := now.UnixMilli()
	seen := map[dnsstore.ID]bool{}
	for _, dl := range leases {
		if !dl.NeverExpires && !dl.Expiry.After(now) {
			st.Expired++
			continue
		}
		l, ok := importLease(dl, scopes, &st)
		if !ok {
			continue
		}
		id := dhcpserver.LeaseRowID(l.Scope, l.IP)
		if seen[id] {
			continue
		}
		seen[id] = true
		body, rev, exists := v.Get(dhcpserver.RowLease, id)
		if !exists {
			out = append(out, leaseWrite(id, &l, 0))
			st.New++
			continue
		}
		cur, err := dhcpserver.DecodeLease(body)
		if err != nil {
			st.Unsupported++
			continue
		}
		switch {
		case cur.ClientKey == l.ClientKey && cur.State == dhcpserver.StateActive && cur.Expiry >= l.Expiry:
			st.Current++
		case cur.ClientKey == l.ClientKey:
			if cur.State == dhcpserver.StateActive && cur.Start != 0 {
				l.Start = cur.Start
			}
			out = append(out, leaseWrite(id, &l, rev))
			st.Extended++
		case cur.Held(nowMs):
			w := leaseWrite(id, &l, 0)
			if _, _, done := v.Get(dhcpserver.RowConflict, conflictID(id, w.Body)); done {
				st.Current++
				continue
			}
			out = append(out, w)
			st.Conflicts++
		default:
			hist := cur
			hist.Ended, hist.EndReason = nowMs, dhcpserver.EndReused
			out = append(out, dhcpserver.OutboxOp{Type: dhcpserver.RowHistory, ID: dhcpserver.HistoryRowID(&hist), Body: hist.Encode()})
			out = append(out, leaseWrite(id, &l, rev))
			st.Replaced++
		}
	}
	return out, st
}

func leaseWrite(id dnsstore.ID, l *dhcpserver.Lease, base uint64) dhcpserver.OutboxOp {
	return dhcpserver.OutboxOp{Type: dhcpserver.RowLease, ID: id, Body: l.Encode(), Base: base}
}

// importLease maps one dnsmasq lease; every field derives from the lease file and the scope, so a repeat pass
// builds the identical row.
func importLease(dl dhcplease.Lease, scopes []ImportScope, st *ImportStats) (dhcpserver.Lease, bool) {
	ip, err := netip.ParseAddr(dl.IP)
	if err != nil || !ip.Is4() {
		st.Unsupported++
		return dhcpserver.Lease{}, false
	}
	var sc *ImportScope
	for i := range scopes {
		if scopes[i].Subnet.Contains(ip) {
			if sc != nil {
				st.NoScope++
				return dhcpserver.Lease{}, false
			}
			sc = &scopes[i]
		}
	}
	if sc == nil {
		st.NoScope++
		return dhcpserver.Lease{}, false
	}
	mac, err := net.ParseMAC(dl.MAC)
	if err != nil || len(mac) != 6 {
		st.Unsupported++
		return dhcpserver.Lease{}, false
	}
	key := append([]byte{1}, mac...)
	if dl.ClientID != "" {
		id, err := hex.DecodeString(strings.ReplaceAll(dl.ClientID, ":", ""))
		if err != nil || len(id) == 0 {
			st.Unsupported++
			return dhcpserver.Lease{}, false
		}
		key = id
	}
	l := dhcpserver.Lease{Scope: sc.Name, IP: ip.As4(), ClientKey: string(key), HWAddr: slices.Clone([]byte(mac)),
		Hostname: dl.Hostname, State: dhcpserver.StateActive}
	switch {
	case dl.NeverExpires:
		l.Expiry, l.LeaseSecs = dhcpserver.NeverExpires, ^uint32(0)
	default:
		l.Expiry = dl.Expiry.UnixMilli()
		if sc.Lease > 0 && sc.Lease != time.Duration(dhcpserver.InfiniteLease) {
			l.LeaseSecs = uint32(min(sc.Lease/time.Second, 1<<31))
			l.Start = l.Expiry - int64(l.LeaseSecs)*1000
		}
	}
	return l, true
}
