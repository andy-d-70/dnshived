// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package leasesvc

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"time"

	"dnshived/internal/dhcplease"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

// RestoreLease is one lease of a backup. Scope, ClientID and LeaseSecs are empty in backups of older versions.
type RestoreLease struct {
	Scope     string
	MAC       string
	IP        string
	ClientID  string // hex
	Hostname  string
	LeaseSecs uint32
	ExpiresAt int64 // unix seconds, 0 = never
}

// RestoreStats counts what a restore did with the backup's leases.
type RestoreStats struct {
	Restored    int `json:"restored"`
	Current     int `json:"already_current"`
	Superseded  int `json:"superseded"`
	Conflicts   int `json:"conflicts"`
	Expired     int `json:"expired"`
	NoScope     int `json:"no_scope"`
	Unsupported int `json:"unsupported"`
}

const maxScopeName = 255

// RestoreWrites turns backed up leases into lease writes against v. What the cluster decided after the backup stays:
// a held lease is never replaced (another client's becomes a conflict row), a released or declined one is not revived,
// and a client that holds another address of the scope by now keeps only that one. scopes is used for leases that
// carry no scope name; a named scope need not be configured yet.
func RestoreWrites(v *dnsstore.View, leases []RestoreLease, scopes []ImportScope, now time.Time) ([]dhcpserver.OutboxOp, RestoreStats) {
	var st RestoreStats
	var out []dhcpserver.OutboxOp
	nowMs := now.UnixMilli()

	type holder struct{ scope, mac string }
	holds := map[holder][4]byte{}
	v.Range(dhcpserver.RowLease, func(_ dnsstore.ID, _ uint64, body []byte) bool {
		if l, err := dhcpserver.DecodeLease(body); err == nil && l.Held(nowMs) {
			holds[holder{l.Scope, string(l.HWAddr)}] = l.IP
		}
		return true
	})

	seen := map[dnsstore.ID]bool{}
	for _, r := range leases {
		if r.ExpiresAt != 0 && r.ExpiresAt <= now.Unix() {
			st.Expired++
			continue
		}
		l, ok := restoreLease(r, scopes, &st)
		if !ok {
			continue
		}
		id := dhcpserver.LeaseRowID(l.Scope, l.IP)
		if seen[id] {
			continue
		}
		seen[id] = true
		if ip, has := holds[holder{l.Scope, string(l.HWAddr)}]; has && ip != l.IP {
			st.Superseded++
			continue
		}
		body, rev, exists := v.Get(dhcpserver.RowLease, id)
		if !exists {
			out = append(out, leaseWrite(id, &l, 0))
			st.Restored++
			continue
		}
		cur, err := dhcpserver.DecodeLease(body)
		if err != nil {
			st.Unsupported++
			continue
		}
		same := cur.ClientKey == l.ClientKey || bytes.Equal(cur.HWAddr, l.HWAddr)
		switch {
		case cur.Held(nowMs) && same:
			st.Current++
		case cur.Held(nowMs):
			w := leaseWrite(id, &l, 0)
			if _, _, done := v.Get(dhcpserver.RowConflict, conflictID(id, w.Body)); !done {
				out = append(out, w)
			}
			st.Conflicts++
		case cur.State == dhcpserver.StateDeclined && cur.Expiry > nowMs, cur.State != dhcpserver.StateActive && same:
			st.Superseded++
		default:
			hist := cur
			hist.Ended, hist.EndReason = nowMs, dhcpserver.EndReused
			out = append(out, dhcpserver.OutboxOp{Type: dhcpserver.RowHistory, ID: dhcpserver.HistoryRowID(&hist), Body: hist.Encode()})
			out = append(out, leaseWrite(id, &l, rev))
			st.Restored++
		}
	}
	return out, st
}

// RestoreRows turns backed up history and conflict rows into writes of those the store does not have. skipped counts
// rows that cannot be read.
func RestoreRows(v *dnsstore.View, history, conflicts [][]byte) (out []dhcpserver.OutboxOp, skipped int) {
	seen := map[dnsstore.ID]bool{}
	add := func(typ uint8, id dnsstore.ID, body []byte) {
		if !seen[id] {
			seen[id] = true
			out = append(out, dhcpserver.OutboxOp{Type: typ, ID: id, Body: body})
		}
	}
	for _, body := range history {
		l, err := dhcpserver.DecodeLease(body)
		if err != nil {
			skipped++
			continue
		}
		id := dhcpserver.HistoryRowID(&l)
		if old, _, ok := v.Get(dhcpserver.RowHistory, id); ok {
			if was, err := dhcpserver.DecodeLease(old); err == nil && was.Ended >= l.Ended {
				continue
			}
		}
		add(dhcpserver.RowHistory, id, body)
	}
	for _, body := range conflicts {
		l, err := dhcpserver.DecodeLease(body)
		if err != nil {
			skipped++
			continue
		}
		id := conflictID(dhcpserver.LeaseRowID(l.Scope, l.IP), body)
		if _, _, ok := v.Get(dhcpserver.RowConflict, id); !ok {
			add(dhcpserver.RowConflict, id, body)
		}
	}
	return out, skipped
}

func restoreLease(r RestoreLease, scopes []ImportScope, st *RestoreStats) (dhcpserver.Lease, bool) {
	dl := dhcplease.Lease{MAC: r.MAC, IP: r.IP, ClientID: r.ClientID, Hostname: r.Hostname, NeverExpires: r.ExpiresAt == 0}
	if !dl.NeverExpires {
		dl.Expiry = time.Unix(r.ExpiresAt, 0)
	}
	// A name from a file is not trusted more than one from a client: it ends up in DNS names and hosts files.
	if len(dl.Hostname) > maxScopeName || strings.ContainsFunc(dl.Hostname, func(c rune) bool { return c <= ' ' || c == 0x7f }) {
		dl.Hostname = ""
	}
	var count ImportStats
	if r.Scope == "" {
		l, ok := importLease(dl, scopes, &count)
		st.NoScope += count.NoScope
		st.Unsupported += count.Unsupported
		return l, ok
	}
	ip, err := netip.ParseAddr(r.IP)
	mac, macErr := net.ParseMAC(r.MAC)
	if err != nil || !ip.Is4() || macErr != nil || len(mac) != 6 || len(r.Scope) > maxScopeName {
		st.Unsupported++
		return dhcpserver.Lease{}, false
	}
	key := append([]byte{1}, mac...)
	if r.ClientID != "" {
		if key, err = hex.DecodeString(r.ClientID); err != nil || len(key) == 0 || len(key) > 255 {
			st.Unsupported++
			return dhcpserver.Lease{}, false
		}
	}
	l := dhcpserver.Lease{Scope: r.Scope, IP: ip.As4(), ClientKey: string(key), HWAddr: []byte(mac), Hostname: dl.Hostname,
		State: dhcpserver.StateActive, LeaseSecs: r.LeaseSecs}
	if dl.NeverExpires {
		l.Expiry, l.LeaseSecs = dhcpserver.NeverExpires, ^uint32(0)
		return l, true
	}
	l.Expiry = dl.Expiry.UnixMilli()
	if l.LeaseSecs > 0 {
		l.Start = l.Expiry - int64(l.LeaseSecs)*1000
	}
	return l, true
}
