// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"dnshived/internal/agent"
	"dnshived/internal/backup"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
	"dnshived/internal/leasesvc"
	"dnshived/internal/leasesync"
	"dnshived/internal/loglevel"
)

const maxLeaseRestoreBody = 64 << 20

// backupLeases are the leases a backup holds: every held lease of the lease store, and those of dnsmasq's tables for
// addresses the store does not have.
func backupLeases(v *dnsstore.View, others []leasesync.SyncedLease, now time.Time) []backup.LeaseEntry {
	var out []backup.LeaseEntry
	have := map[string]bool{}
	if v != nil {
		ms := now.UnixMilli()
		v.Range(dhcpserver.RowLease, func(_ dnsstore.ID, _ uint64, body []byte) bool {
			l, err := dhcpserver.DecodeLease(body)
			if err != nil || !l.Held(ms) || len(l.HWAddr) != 6 {
				return true
			}
			e := backup.LeaseEntry{Scope: l.Scope, MAC: net.HardwareAddr(l.HWAddr).String(), IP: netip.AddrFrom4(l.IP).String(),
				ClientID: hex.EncodeToString([]byte(l.ClientKey)), Hostname: l.Hostname, LeaseSecs: l.LeaseSecs}
			if l.Expiry != dhcpserver.NeverExpires {
				e.ExpiresAt = l.Expiry / 1000
			}
			out = append(out, e)
			have[e.IP] = true
			return true
		})
	}
	for _, l := range others {
		if !have[l.IP] {
			out = append(out, backup.LeaseEntry{MAC: l.MAC, IP: l.IP, ExpiresAt: l.ExpiresAt, Hostname: l.Hostname})
		}
	}
	return out
}

// A backup must stay small enough to be uploaded again, so these rows are capped, the newest kept.
const (
	maxBackupHistory   = 100_000
	maxBackupConflicts = 10_000
)

// backupLeaseRows are the history and conflict rows a backup holds.
func backupLeaseRows(v *dnsstore.View) (history, conflicts [][]byte) {
	if v == nil {
		return nil, nil
	}
	return newestLeaseRows(v, dhcpserver.RowHistory, maxBackupHistory, "history"),
		newestLeaseRows(v, dhcpserver.RowConflict, maxBackupConflicts, "conflict")
}

func newestLeaseRows(v *dnsstore.View, typ uint8, limit int, what string) [][]byte {
	type row struct {
		rev  uint64
		body []byte
	}
	var rows []row
	v.Range(typ, func(_ dnsstore.ID, rev uint64, body []byte) bool {
		rows = append(rows, row{rev, body})
		return true
	})
	if len(rows) > limit {
		slices.SortFunc(rows, func(a, b row) int { return cmp.Compare(b.rev, a.rev) })
		log.Printf("[BACKUP] the lease %s has %d rows, the backup holds the newest %d", what, len(rows), limit)
		rows = rows[:limit]
	}
	out := make([][]byte, len(rows))
	for i, r := range rows {
		out[i] = append([]byte(nil), r.body...)
	}
	return out
}

// restoreRows writes backed up history and conflict rows the store lacks.
func (l *leaseRuntime) restoreRows(history, conflicts [][]byte) (written, skipped int, err error) {
	writes, skipped := leasesvc.RestoreRows(l.store.View(), history, conflicts)
	for len(writes) > 0 {
		n := min(len(writes), leaseImportBatch)
		ans, err := l.propose(writes[:n])
		if err != nil {
			return written, skipped, err
		}
		written += len(ans.Accepted)
		skipped += len(ans.Conflicts)
		writes = writes[n:]
	}
	return written, skipped, nil
}

// restore writes backed up leases through the lease gate; the relays receive them like any replicated lease.
func (l *leaseRuntime) restore(entries []backup.LeaseEntry, scopes []leasesvc.ImportScope, now time.Time) (leasesvc.RestoreStats, error) {
	leases := make([]leasesvc.RestoreLease, len(entries))
	for i, e := range entries {
		leases[i] = leasesvc.RestoreLease{Scope: e.Scope, MAC: e.MAC, IP: e.IP, ClientID: e.ClientID, Hostname: e.Hostname,
			LeaseSecs: e.LeaseSecs, ExpiresAt: e.ExpiresAt}
	}
	view := l.store.View()
	writes, stats := leasesvc.RestoreWrites(view, leases, scopes, now)
	// Writes over another client's running lease are refused by design and already counted.
	expected := map[dnsstore.ID]bool{}
	for _, w := range writes {
		if _, _, held := view.Get(w.Type, w.ID); held && w.Type == dhcpserver.RowLease && w.Base == 0 {
			expected[w.ID] = true
		}
	}
	for len(writes) > 0 {
		n := min(len(writes), leaseImportBatch)
		ans, err := l.propose(writes[:n])
		if err != nil {
			return stats, err
		}
		// Refused at the leader: another write got there first.
		for _, id := range ans.Conflicts {
			if !expected[id] && stats.Restored > 0 {
				stats.Restored--
				stats.Conflicts++
			}
		}
		writes = writes[n:]
	}
	l.poke()
	return stats, nil
}

func handleLeaseRestore(ag *agent.Agent, events func(string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req backup.LeaseData
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLeaseRestoreBody)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		cfg := currentConfig.Load()
		out := map[string]any{}
		applied := 0
		l := leaseStore.Load()
		if l == nil && cfg.OwnServers {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "leases not restored: the lease store is not open"})
			return
		}
		if l != nil {
			stats, err := l.restore(req.Leases, importScopes(cfg), time.Now())
			if err != nil {
				loglevel.Warnf("[LEASESTORE:RESTORE] %v", err)
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "not all leases restored, run the restore again: " + err.Error(), "lease_store": stats})
				return
			}
			applied, out["lease_store"] = stats.Restored, stats
			// After the leases, so that a row the restore itself just wrote counts as present.
			written, skipped, err := l.restoreRows(req.History, req.Conflicts)
			if err != nil {
				loglevel.Warnf("[LEASESTORE:RESTORE] history: %v", err)
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "leases restored, history not completely, run the restore again: " + err.Error(), "lease_store": stats})
				return
			}
			out["history_rows"], out["history_skipped"] = written, skipped
		}
		// dnsmasq's own tables, while it still hands out the leases.
		if !cfg.OwnServers {
			old := make([]leasesync.SyncedLease, len(req.Leases))
			for i, e := range req.Leases {
				old[i] = leasesync.SyncedLease{MAC: e.MAC, IP: e.IP, ExpiresAt: e.ExpiresAt, Hostname: e.Hostname}
			}
			applied = max(applied, ag.SeedPeerLeasesFromRestore(old))
		}
		out["applied"] = applied
		events("wrote " + strconv.Itoa(applied) + " lease(s) from a backup restore or client import")
		writeJSON(w, http.StatusOK, out)
	}
}
