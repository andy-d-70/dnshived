// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcplease"
	"dnshived/internal/leasesync"
	"dnshived/internal/loglevel"
	"dnshived/internal/relayrender"
)

// The central dnsmasq units stop only once the relay that replaces each one has taken its work over, so that
// switching own_servers on leaves no gap.
func (a *Agent) dnsmasqDNSUnneeded() bool {
	return a.ownServers.Load() && a.dnsRelayDirect.Load() && a.unitActive("dnshived-dnsrelay.service")
}

func (a *Agent) dnsmasqDHCPUnneeded() bool {
	return a.ownServers.Load() && a.dhcpAllOwn.Load() && a.unitActive("dnshived-relay.service")
}

// retireDnsmasq stops a central dnsmasq unit; hash is forgotten so that switching back starts it again.
func (a *Agent) retireDnsmasq(name string, hash *string) error {
	a.mu.Lock()
	*hash = ""
	a.mu.Unlock()
	if !a.unitActive("dnshived-dnsmasq@" + name + ".service") {
		return nil
	}
	if a.helperClient == nil {
		return errNoHelper
	}
	defer a.unitsChanged()
	if err := a.helperClient.StopDnsmasq(name); err != nil {
		return fmt.Errorf("stop dnshived-dnsmasq@%s: %w", name, err)
	}
	loglevel.Infof("[AGENT:DNSMASQ_RETIRED] dnshived-dnsmasq@%s stopped: the relays serve without it", name)
	return nil
}

// noteDHCPCoverage records whether the relay's own server answers every scope it is given.
func (a *Agent) noteDHCPCoverage(cluster config.Cluster, opts relayrender.Options) {
	all := a.ownServers.Load()
	if all {
		for _, why := range relayrender.LocalServeStatus(cluster, opts) {
			if why != "" {
				all = false
				break
			}
		}
	}
	a.dhcpAllOwn.Store(all)
}

// exportStoreLeases puts the lease store's leases into dnsmasq's lease file before dnsmasq starts, so that it does
// not hand out an address the own server gave away.
func (a *Agent) exportStoreLeases(path string) error {
	a.storeLeasesMu.Lock()
	store := slices.Clone(a.storeDHCPLeases)
	a.storeLeasesMu.Unlock()
	if len(store) == 0 {
		return nil
	}
	old, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	text := mergeLeaseFile(string(old), store, time.Now())
	if text == string(old) {
		return nil
	}
	if err := atomicWriteFile(path, []byte(text), 0o640); err != nil {
		return err
	}
	return chownToDnshivedGroup(path)
}

// mergeLeaseFile adds store leases to the content of a dnsmasq lease file: for each address the lease that runs
// longer stays. Lines that are not leases are kept.
func mergeLeaseFile(old string, store []leasesync.SyncedLease, now time.Time) string {
	lines := strings.Split(strings.TrimRight(old, "\n"), "\n")
	if old == "" {
		lines = nil
	}
	at := make(map[string]int, len(lines)) // address -> line
	for i, l := range lines {
		if f := strings.Fields(l); len(f) >= 5 {
			at[f[2]] = i
		}
	}
	for _, l := range store {
		if l.ExpiresAt != 0 && l.ExpiresAt <= now.Unix() || !dhcplease.ValidLeaseFields(l.MAC, l.IP) {
			continue
		}
		host := l.Hostname
		if !publishableName.MatchString(strings.ToLower(host)) {
			host = "*"
		}
		line := strconv.FormatInt(l.ExpiresAt, 10) + " " + strings.ToLower(l.MAC) + " " + l.IP + " " + host + " *"
		i, ok := at[l.IP]
		if !ok {
			at[l.IP] = len(lines)
			lines = append(lines, line)
			continue
		}
		f := strings.Fields(lines[i])
		if exp, err := strconv.ParseInt(f[0], 10, 64); err == nil && runsLonger(l.ExpiresAt, exp) {
			lines[i] = line
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}
