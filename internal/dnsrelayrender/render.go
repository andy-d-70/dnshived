// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package dnsrelayrender derives the standalone dnshived-dnsrelay binary's
// own JSON config from a live dnshived cluster config.
package dnsrelayrender

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync/atomic"

	"dnshived/internal/access"
	"dnshived/internal/config"
	"dnshived/internal/dnscentralrender"
	"dnshived/internal/ifname"
	"dnshived/internal/ownership"
)

// RelayConfig mirrors the subset of cmd/dnshived-dnsrelay's own Config
// struct this renderer actually populates.
type RelayConfig struct {
	Upstreams         []string `json:"upstreams"`
	AllowedInterfaces []string `json:"allowed_interfaces"`
	CacheSize         int      `json:"cache_size,omitempty"`
	CacheMaxBytes     int      `json:"cache_max_bytes,omitempty"`

	// Access and AccessAlways are the access list and the addresses served no matter what; both stay empty until
	// every core can enforce the list.
	Access       *access.Config `json:"access,omitempty"`
	AccessAlways []string       `json:"access_always,omitempty"`

	// LocalReverse and QueryLog are set while the relay forwards itself: dnsmasq did both until then.
	LocalReverse []string `json:"local_reverse,omitempty"`
	QueryLog     bool     `json:"query_log,omitempty"`
	LogLevel     string   `json:"log_level,omitempty"`
	// RebindProtection is only written while the relay forwards itself: the answers of dnsmasq include local records.
	RebindProtection bool     `json:"rebind_protection,omitempty"`
	RebindAllow      []string `json:"rebind_allow,omitempty"`
}

// directUpstreams, while set, are written into the relay config in place of the central dnsmasq.
var directUpstreams atomic.Pointer[[]string]

// SetDirectUpstreams makes the relay forward to these servers itself; nil goes back to the central dnsmasq. Safe for
// concurrent use.
func SetDirectUpstreams(list []string) {
	if list == nil {
		directUpstreams.Store(nil)
		return
	}
	c := slices.Clone(list)
	directUpstreams.Store(&c)
}

// Direct says whether the relay is being told to forward itself.
func Direct() bool { return directUpstreams.Load() != nil }

func RenderRelayConfig(cluster config.Cluster) (RelayConfig, error) {
	upstream := cluster.CoreDNSAddress
	if upstream == "" {
		upstream = dnscentralrender.DefaultAddress
	}
	cfg := RelayConfig{
		Upstreams:     []string{upstream},
		CacheSize:     cluster.DNSRelayCacheSize,
		CacheMaxBytes: cluster.DNSRelayCacheMaxBytes,
		LogLevel:      cluster.LogLevel,
	}
	if direct := directUpstreams.Load(); direct != nil {
		cfg.Upstreams = slices.Clone(*direct)
		cfg.QueryLog = cluster.CoreDNSQueryLogging
		if cluster.DNSRebindProtection {
			cfg.RebindProtection, cfg.RebindAllow = true, cluster.DNSRebindAllow
		}
	}

	if cluster.Access != nil && cluster.AccessListActive {
		cfg.Access = cluster.Access
		cfg.AccessAlways = cluster.AccessAlways()
	}

	names := make([]string, 0, len(cluster.Scopes))
	for name := range cluster.Scopes {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		sc := cluster.Scopes[name]
		if sc.DNSMasqDisabled {
			continue
		}
		cfg.AllowedInterfaces = append(cfg.AllowedInterfaces, ifname.InterfaceName(sc.Parent, sc.VLANID))
		if p, err := netip.ParsePrefix(sc.NodeIP); err == nil && p.Addr().Is4() && directUpstreams.Load() != nil {
			cfg.LocalReverse = append(cfg.LocalReverse, p.Masked().String())
		}
	}

	if len(cfg.AllowedInterfaces) == 0 {
		return RelayConfig{}, fmt.Errorf("no scope in cluster config is eligible for the DNS relay -- nothing for it to serve")
	}
	return cfg, nil
}

type tables struct {
	file    string
	retired []string
}

var tableFiles atomic.Pointer[tables]

// SetTableFiles names the answer table written into the relay config ("" = none) and the tables not written any
// more: a relay config naming one of those loses the entry, so an outdated table is never served after its switch
// went off. Safe for concurrent use.
func SetTableFiles(file string, retired ...string) {
	tableFiles.Store(&tables{file, slices.Clone(retired)})
}

// TableFile is the answer table set with SetTableFiles.
func TableFile() string {
	if t := tableFiles.Load(); t != nil {
		return t.file
	}
	return ""
}

func retiredTableFiles() []string {
	if t := tableFiles.Load(); t != nil {
		return t.retired
	}
	return nil
}

// FeedSocket, when set by the daemon, is written into the relay config as the socket to follow the table feed on.
var FeedSocket string

// WriteRelayConfig renders cluster and MERGES the result into whatever's
// already at path, rather than overwriting the file wholesale.
func WriteRelayConfig(path string, cluster config.Cluster) error {
	rendered, err := RenderRelayConfig(cluster)
	if err != nil {
		return err
	}

	existing := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &existing)
	}

	upstreams := make([]any, len(rendered.Upstreams))
	for i, u := range rendered.Upstreams {
		upstreams[i] = u
	}
	ifaces := make([]any, len(rendered.AllowedInterfaces))
	for i, ifn := range rendered.AllowedInterfaces {
		ifaces[i] = ifn
	}
	existing["upstreams"] = upstreams
	existing["allowed_interfaces"] = ifaces
	if rendered.CacheSize != 0 {
		existing["cache_size"] = rendered.CacheSize
	}
	if rendered.CacheMaxBytes != 0 {
		existing["cache_max_bytes"] = rendered.CacheMaxBytes
	}
	if file := TableFile(); file != "" {
		existing["table_file"] = file
	} else if name, _ := existing["table_file"].(string); name != "" && slices.Contains(retiredTableFiles(), name) {
		delete(existing, "table_file")
	}
	if FeedSocket != "" {
		existing["feed_socket"] = FeedSocket
	} else {
		delete(existing, "feed_socket")
	}
	delete(existing, "local_reverse")
	delete(existing, "query_log")
	if len(rendered.LocalReverse) > 0 {
		existing["local_reverse"] = rendered.LocalReverse
	}
	if rendered.QueryLog {
		existing["query_log"] = true
	}
	delete(existing, "log_level")
	if rendered.LogLevel != "" {
		existing["log_level"] = rendered.LogLevel
	}
	delete(existing, "rebind_protection")
	delete(existing, "rebind_allow")
	if rendered.RebindProtection {
		existing["rebind_protection"] = true
		if len(rendered.RebindAllow) > 0 {
			existing["rebind_allow"] = rendered.RebindAllow
		}
	}
	if rendered.Access != nil {
		existing["access"] = rendered.Access
		existing["access_always"] = rendered.AccessAlways
	} else {
		delete(existing, "access")
		delete(existing, "access_always")
	}

	data, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal relay config: %w", err)
	}
	// Nothing in it is secret, and the relay shares no group with the daemon.
	if err := atomicWriteFile(path, data, 0644); err != nil {
		return err
	}
	return chownToDnshivedGroup(path)
}

// chownToDnshivedGroup sets path's group ownership to the "dnshived"
// system group (created by debian/dnshived.postinst on every real
// install).
func chownToDnshivedGroup(path string) error {
	return ownership.Dnshived(path)
}

// atomicWriteFile writes data to path via a temp file + rename.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
