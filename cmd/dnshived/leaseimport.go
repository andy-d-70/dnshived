// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcpcentralrender"
	"dnshived/internal/dhcplease"
	"dnshived/internal/leasesvc"
	"dnshived/internal/loglevel"
	"dnshived/internal/relayrender"
)

const (
	leaseImportEvery  = 30 * time.Second
	leaseImportForced = 10 * time.Minute
	leaseImportBatch  = 500
)

// leaseImport copies this core's dnsmasq leases into the replicated lease store. mtime, size, full and passes
// belong to the import loop alone; mu guards what the status reports.
type leaseImport struct {
	mtime  time.Time
	size   int64
	full   time.Time
	passes int

	mu    sync.Mutex
	at    time.Time
	stats leasesvc.ImportStats
	err   string
}

func (im *leaseImport) report(at time.Time, stats leasesvc.ImportStats, err string) {
	im.mu.Lock()
	im.at, im.stats, im.err = at, stats, err
	im.mu.Unlock()
}

func (l *leaseRuntime) importLoop(ctx context.Context) {
	t := time.NewTicker(leaseImportEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			cfg := currentConfig.Load()
			if cfg == nil || !l.healthy.Load() {
				continue
			}
			l.importPass(cfg, filepath.Join(dataDir(cfg), dhcpcentralrender.CoreDHCPLeaseFileName), now)
		}
	}
}

// importPass runs when the lease file changed, and at least every ten minutes so that leases that expired or
// rows the cluster changed are looked at again.
func (l *leaseRuntime) importPass(cfg *config.Cluster, path string, now time.Time) {
	im := &l.imp
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		im.report(now, leasesvc.ImportStats{}, "") // no dnsmasq has handed out a lease here
		return
	}
	if err != nil {
		im.report(now, leasesvc.ImportStats{}, err.Error())
		return
	}
	// Without dnsmasq the file only changes when it was written last; looking again at a stale one would bring
	// released leases back.
	if st.ModTime().Equal(im.mtime) && st.Size() == im.size && (cfg.OwnServers || now.Sub(im.full) < leaseImportForced) {
		return
	}
	leases, err := dhcplease.ParseFile(path)
	if err != nil {
		im.report(now, leasesvc.ImportStats{}, err.Error())
		return
	}
	writes, stats := leasesvc.ImportWrites(l.store.View(), leases, importScopes(cfg), now)
	for len(writes) > 0 {
		n := min(len(writes), leaseImportBatch)
		if _, err := l.propose(writes[:n]); err != nil {
			im.report(now, stats, err.Error())
			loglevel.Warnf("[LEASESTORE:IMPORT] dnsmasq leases not copied (%v); next try in %s", err, leaseImportEvery)
			return
		}
		writes = writes[n:]
	}
	im.report(now, stats, "")
	im.mtime, im.size, im.full = st.ModTime(), st.Size(), now
	im.passes++
	if stats.Writes() || im.passes == 1 {
		loglevel.Infof("[LEASESTORE:IMPORT] dnsmasq leases: %d new, %d extended, %d took an expired address (old lease kept in the history), %d kept as conflicts; %d current, %d expired, %d outside every scope, %d unsupported",
			stats.New, stats.Extended, stats.Replaced, stats.Conflicts, stats.Current, stats.Expired, stats.NoScope, stats.Unsupported)
	}
}

func importScopes(cfg *config.Cluster) []leasesvc.ImportScope {
	names := make([]string, 0, len(cfg.Scopes))
	for name := range cfg.Scopes {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []leasesvc.ImportScope
	for _, name := range names {
		vip, err := netip.ParsePrefix(cfg.Scopes[name].VIP)
		if err != nil || !vip.Addr().Is4() {
			continue
		}
		s := leasesvc.ImportScope{Name: name, Subnet: vip.Masked()}
		if ans, ok := dhcpcentralrender.ScopeAnswer(*cfg, name); ok {
			if d, err := relayrender.ParseLeaseTime(ans.LeaseTime); err == nil {
				s.Lease = d
			}
		}
		out = append(out, s)
	}
	return out
}

func (l *leaseRuntime) importStatus() map[string]any {
	im := &l.imp
	im.mu.Lock()
	defer im.mu.Unlock()
	if im.at.IsZero() && im.err == "" {
		return nil
	}
	return map[string]any{"at": im.at, "stats": im.stats, "error": im.err}
}
