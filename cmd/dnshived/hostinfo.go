// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bufio"
	"io"
	"os"
	"strings"
	"sync"

	"dnshived/internal/config"
)

// osName is this host's operating system as "ID-VERSION_ID" from os-release (for example debian-13), read once.
var osName = sync.OnceValue(func() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseOSRelease(f)
})

func parseOSRelease(r io.Reader) string {
	var id, ver string
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			ver = v
		}
	}
	if id == "" {
		return ""
	}
	if ver == "" {
		return id
	}
	return id + "-" + ver
}

// featureSet is which optional features this core runs. The switch files are read when the daemon starts, as the
// features themselves are.
type featureSet struct {
	Journal       bool `json:"config_journal"`
	DNSStore      bool `json:"dns_store"`
	DNSFeed       bool `json:"dns_feed"`
	LeaseStore    bool `json:"lease_store"`
	OwnDHCPScopes int  `json:"own_dhcp_scopes"`
	OutageRules   bool `json:"outage_rules"`
}

var startFeatures = sync.OnceValue(func() featureSet {
	on := func(p string) bool { _, err := os.Stat(p); return err == nil }
	return featureSet{Journal: on(cfgJournalEnableFile), DNSStore: on(dnsStoreEnableFile), DNSFeed: on(dnsFeedEnableFile), LeaseStore: on(leaseStoreEnableFile)}
})

func featuresOf(c *config.Cluster) featureSet {
	f := startFeatures()
	if c == nil {
		return f
	}
	f.OutageRules = c.OutageRulesActive
	for _, sc := range c.Scopes {
		if sc.DHCPLocalServer {
			f.OwnDHCPScopes++
		}
	}
	return f
}
