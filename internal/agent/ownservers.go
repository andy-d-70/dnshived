// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/activation"
	"dnshived/internal/config"
	"dnshived/internal/dhcplease"
	"dnshived/internal/dnsrelayrender"
	"dnshived/internal/leasesync"
	"dnshived/internal/loglevel"
	"dnshived/internal/relayrender"
)

// dnsRelayStatsPath is what the DNS relay reports about itself.
var dnsRelayStatsPath = DNSRelayStatsPath

// A relay process from before an upgrade still writes here.
var dnsRelayStatsOldPath = "/var/lib/dnshived-dnsrelay/stats.json"

// DNSRelayStatsFile is the statistics file of the running DNS relay.
func DNSRelayStatsFile() string {
	if _, err := os.Stat(dnsRelayStatsPath); errors.Is(err, fs.ErrNotExist) {
		return dnsRelayStatsOldPath
	}
	return dnsRelayStatsPath
}

// dnsRelayUpstreams is the list the running DNS relay says it uses; nil when it does not say, as older ones do not.
func dnsRelayUpstreams() []string {
	b, err := os.ReadFile(DNSRelayStatsFile())
	if err != nil {
		return nil
	}
	var st struct {
		Upstreams *[]string `json:"upstreams"`
	}
	if json.Unmarshal(b, &st) != nil || st.Upstreams == nil {
		return nil
	}
	return append([]string{}, *st.Upstreams...)
}

// dnsmasqMissing: the packages no longer bring dnsmasq, and there is nothing to start where it is not installed.
var dnsmasqMissing = func() bool {
	_, err := os.Stat(dnsmasqBinary)
	return errors.Is(err, fs.ErrNotExist)
}

// nothingServed: the relays are started only for a scope, so without one there is no relay to wait for and nothing
// that asks dnsmasq.
func (a *Agent) nothingServed() bool {
	for _, sc := range a.allScopes() {
		if !sc.DNSMasqDisabled {
			return false
		}
	}
	return true
}

// The central dnsmasq units stop only once the running relay that replaces each one has taken its work over, so that
// switching own_servers on leaves no gap. A relay process from before an upgrade never qualifies.
func (a *Agent) dnsmasqDNSUnneeded() bool {
	if a.ownServers.Load() && (dnsmasqMissing() || a.nothingServed()) {
		return true
	}
	if !a.ownServers.Load() || !a.unitActive("dnshived-dnsrelay.service") {
		return false
	}
	want, got := a.dnsRelayDirect.Load(), dnsRelayUpstreams()
	ok := want != nil && got != nil && slices.Equal(*want, got)
	a.noteRetireWait("DNS", ok)
	return ok
}

func (a *Agent) dnsmasqDHCPUnneeded() bool {
	if a.ownServers.Load() && (dnsmasqMissing() || a.nothingServed()) {
		return true
	}
	if !a.ownServers.Load() || !a.dhcpAllOwn.Load() || !a.unitActive("dnshived-dhcp-relay.service") || a.relayGate == nil {
		return false
	}
	v, err := a.relayVersion()
	if err != nil {
		return false
	}
	cmp, known := activation.Compare(v, activation.OwnServersVersion)
	a.noteRetireWait("DHCP", known && cmp >= 0)
	return known && cmp >= 0
}

// noteRetireWait says once why a dnsmasq still runs although own_servers is on.
func (a *Agent) noteRetireWait(what string, ready bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.retireWaiting == nil {
		a.retireWaiting = map[string]bool{}
	}
	if !ready && !a.retireWaiting[what] {
		loglevel.Infof("[AGENT:DNSMASQ_KEPT] the running %s relay has not taken over yet; a relay process from before an upgrade needs one restart", what)
	}
	a.retireWaiting[what] = !ready
}

func (a *Agent) relayVersion() (string, error) {
	c, ok := a.relayGate.(interface{ Version() (string, error) })
	if !ok {
		return "", fmt.Errorf("the relay gate cannot be asked for its version")
	}
	return c.Version()
}

// directUpstreams is the upstream list of a DNS relay configuration that forwards itself, nil for one that does not.
func directUpstreams(list []string) *[]string {
	if !dnsrelayrender.Direct() {
		return nil
	}
	c := append([]string{}, list...)
	return &c
}

// retireDnsmasq stops a central dnsmasq unit; hash is forgotten so that switching back starts it again.
func (a *Agent) retireDnsmasq(name string, hash *string) error {
	a.mu.Lock()
	*hash = ""
	// A configuration dnsmasq refused is no longer waiting for anything.
	path := coreDNSConfigPath(a.dataDir)
	if name == "core-dhcp" {
		path = coreDHCPConfigPath(a.dataDir)
	}
	delete(a.refusedConfigs, path)
	a.mu.Unlock()
	if !a.unitActive("dnshived-dnsmasq@" + name + ".service") {
		return nil
	}
	if a.helperClient == nil {
		return errNoHelper
	}
	defer a.unitsChanged()
	if err := a.helperClient.StopDnsmasqUnscoped(name); err != nil {
		return fmt.Errorf("stop dnshived-dnsmasq@%s: %w", name, err)
	}
	loglevel.Infof("[AGENT:DNSMASQ_RETIRED] dnshived-dnsmasq@%s stopped: the relays serve without it", name)
	return nil
}

// noteDHCPCoverage records whether the relay's own server answers every scope it is given.
func (a *Agent) noteDHCPCoverage(cluster config.Cluster, opts relayrender.Options) {
	all := a.ownServers.Load()
	if all {
		status := relayrender.LocalServeStatus(cluster, opts)
		// every scope must have been looked at: an empty answer is not "all of them"
		all = len(status) == len(cluster.Scopes)
		for _, why := range status {
			if why != "" {
				all = false
				break
			}
		}
	}
	a.dhcpAllOwn.Store(all)
	a.noteSkippedOptions(cluster, opts)
}

// noteSkippedOptions keeps and logs the option lines, reservations and server entries the relay's server leaves out.
func (a *Agent) noteSkippedOptions(cluster config.Cluster, opts relayrender.Options) {
	var skipped []string
	if opts.SkipBadOptions {
		skipped = relayrender.SkippedOptions(cluster)
	}
	a.mu.Lock()
	changed := !slices.Equal(a.skippedOptions, skipped)
	a.skippedOptions = skipped
	a.mu.Unlock()
	if changed {
		for _, line := range skipped {
			log.Printf("[AGENT:DHCP_OPTION_SKIPPED] %s", line)
		}
	}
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
