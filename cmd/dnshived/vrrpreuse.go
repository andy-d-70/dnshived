// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"dnshived/internal/activation"
	"dnshived/internal/config"
	"dnshived/internal/relayrender"
)

// vrrpReuseGuard evaluates whether every configured core runs activation.VLANVRRPVersion; nil in tests that do not
// set it (no check).
var vrrpReuseGuard func() activation.Result

// checkVRRPReuse refuses a configuration that reuses a VRRP ID on another VLAN for the first time while a core still
// runs a version that checks the old, cluster-wide rule (it could not load the configuration any more). A reuse that
// live already has is not checked again.
func checkVRRPReuse(live, next *config.Cluster) error {
	if vrrpReuseGuard == nil || next == nil {
		return nil
	}
	reuse := next.VRRPReuse()
	if len(reuse) == 0 || (live != nil && slices.Equal(live.VRRPReuse(), reuse)) {
		return nil
	}
	res := vrrpReuseGuard()
	if res.Active {
		return nil
	}
	var blocking []string
	for _, b := range res.Blocking {
		blocking = append(blocking, fmt.Sprintf("%s (%s)", b.Name, b.Reason))
	}
	return fmt.Errorf("%s: a VRRP ID used on more than one VLAN needs every core on %s or newer; waiting for %s",
		reuse[0], activation.VLANVRRPVersion, strings.Join(blocking, ", "))
}

// dnsDisableGuard evaluates whether every configured core runs activation.DNSDisableVersion; nil in tests that do not
// set it (no check).
var dnsDisableGuard func() activation.Result

// checkDisabledRecords refuses to disable a further DNS record while a core would still answer it.
func checkDisabledRecords(live, next *config.Cluster) error {
	if dnsDisableGuard == nil || next == nil {
		return nil
	}
	already := map[config.DNSRecord]bool{}
	if live != nil {
		for _, r := range config.DisabledLocalDomainRecords(live.LocalDomains) {
			already[r] = true
		}
	}
	for _, r := range config.DisabledLocalDomainRecords(next.LocalDomains) {
		if already[r] {
			continue
		}
		res := dnsDisableGuard()
		if res.Active {
			return nil
		}
		var blocking []string
		for _, b := range res.Blocking {
			blocking = append(blocking, fmt.Sprintf("%s (%s)", b.Name, b.Reason))
		}
		return fmt.Errorf("disabling %s needs every core on %s or newer; waiting for %s",
			r.Name, activation.DNSDisableVersion, strings.Join(blocking, ", "))
	}
	return nil
}

// checkFeatureGates refuses a configuration that uses something a core of the cluster could not honour.
func checkFeatureGates(live, next *config.Cluster) error {
	if err := checkVRRPReuse(live, next); err != nil {
		return err
	}
	if err := checkNewDHCPOptions(live, next); err != nil {
		return err
	}
	if err := checkOwnServers(live, next); err != nil {
		return err
	}
	if err := checkDNSRebind(live, next); err != nil {
		return err
	}
	if err := checkStartBatch(live, next); err != nil {
		return err
	}
	if err := checkDisabledRecords(live, next); err != nil {
		return err
	}
	return checkClusterKeyChange(live, next)
}

// dnsRebindGuard says whether every core knows the rebinding settings; installed by main.
var dnsRebindGuard func() activation.Result

func checkDNSRebind(live, next *config.Cluster) error {
	if next == nil || !next.DNSRebindProtection || live != nil && live.DNSRebindProtection || dnsRebindGuard == nil {
		return nil
	}
	if res := dnsRebindGuard(); !res.Active {
		return fmt.Errorf("dns_rebind_protection: %s", versionBlockers(res))
	}
	return nil
}

// ownServersGuard says whether every core can serve without dnsmasq; installed by main.
var ownServersGuard func() activation.Result

// dnsmasqInstalled says whether this host still has the dnsmasq program; the packages no longer bring it.
var dnsmasqInstalled = func() bool {
	_, err := os.Stat("/usr/sbin/dnsmasq")
	return err == nil
}

// checkOwnServers allows switching dnsmasq off only when every core can do without it and the relays' own DHCP
// server can answer every scope, and while it is off refuses a change that would leave a scope unanswered.
// Switching back is refused only on a host without dnsmasq.
func checkOwnServers(live, next *config.Cluster) error {
	if next == nil {
		return nil
	}
	if !next.OwnServers {
		if live != nil && live.OwnServers && !dnsmasqInstalled() {
			return errors.New("own_servers: cannot be switched off: this core has no dnsmasq; install it on every core first")
		}
		return nil
	}
	was := live != nil && live.OwnServers
	if !was && ownServersGuard != nil {
		if res := ownServersGuard(); !res.Active {
			return fmt.Errorf("own_servers: %s", versionBlockers(res))
		}
	}
	if !was && ownServersLeasesGuard != nil {
		if waiting := ownServersLeasesGuard(); len(waiting) > 0 {
			return fmt.Errorf("own_servers: dnsmasq's leases are not copied yet on %s; try again in a minute", strings.Join(waiting, ", "))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(next.Scopes)) {
		if next.Scopes[name].DNSMasqDisabled {
			continue
		}
		why := relayrender.ServeCheck(*next, name)
		if why == "" || was && live.Scopes[name].VLANID != 0 && relayrender.ServeCheck(*live, name) != "" {
			continue
		}
		return fmt.Errorf("own_servers: the own DHCP server cannot answer scope %s: %s", name, why)
	}
	if _, why := directServers(next); why != "" {
		return fmt.Errorf("own_servers: %s", why)
	}
	return nil
}

// checkNewDHCPOptions refuses an added option line the DHCP server cannot send. Lines already stored are not
// looked at, so that an old one does not block every other change.
func checkNewDHCPOptions(live, next *config.Cluster) error {
	if next == nil {
		return nil
	}
	known := map[string]bool{}
	if live != nil {
		for _, line := range live.DefaultDHCPOptions {
			known[line] = true
		}
		for _, sc := range live.Scopes {
			for _, line := range sc.DHCPOptions {
				known[line] = true
			}
		}
	}
	check := func(where, scope string, lines []string) error {
		for _, line := range lines {
			if known[line] || strings.TrimSpace(line) == "" {
				continue
			}
			if err := relayrender.CheckNewDHCPOption(line, scope); err != nil {
				return fmt.Errorf("DHCP option %q (%s): %w", line, where, err)
			}
		}
		return nil
	}
	if err := check("default options", "", next.DefaultDHCPOptions); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(next.Scopes)) {
		if err := check("scope "+name, name, next.Scopes[name].DHCPOptions); err != nil {
			return err
		}
	}
	return nil
}

// checkStartBatch refuses to change the batch size while a core would drop the setting.
func checkStartBatch(live, next *config.Cluster) error {
	if dnsDisableGuard == nil || next == nil || next.ScopeStartBatch == 0 || (live != nil && live.ScopeStartBatch == next.ScopeStartBatch) {
		return nil
	}
	if res := dnsDisableGuard(); !res.Active {
		return fmt.Errorf("scope_start_batch needs every core on %s or newer", activation.DNSDisableVersion)
	}
	return nil
}
