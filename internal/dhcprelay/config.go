// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"

	"dnshived/internal/access"
	"dnshived/internal/dhcpserver"
)

// Config is the relay's standalone configuration.
type Config struct {
	// LogLevel is the cluster's log_level; empty means auto.
	LogLevel string `json:"log_level,omitempty"`

	// ClientInterfaces lists every VLAN interface this relay listens on for
	// client broadcast traffic (DHCPDISCOVER/REQUEST).
	ClientInterfaces []ClientInterfaceConfig `json:"client_interfaces"`

	// ServerAddr is the DHCP server this relay forwards to, e.g.
	// "127.0.0.21:67" for the central per-worker DHCP-only dnsmasq instance.
	ServerAddr string `json:"server_addr"`

	// ServerInterface optionally scopes the server-facing socket with
	// SO_BINDTODEVICE the same way each client interface is scoped.
	ServerInterface string `json:"server_interface,omitempty"`

	// RateLimit/RateBurst bound how many client requests per second EACH
	// client interface accepts before dropping the rest.
	RateLimit int `json:"rate_limit,omitempty"`
	RateBurst int `json:"rate_burst,omitempty"`

	// PendingPerVLAN caps unanswered requests per client interface;
	// ClientRateLimit/ClientRateBurst limit each client MAC per interface.
	// 0 means the default, -1 turns the limit off.
	PendingPerVLAN  int `json:"pending_per_vlan,omitempty"`
	ClientRateLimit int `json:"client_rate_limit,omitempty"`
	ClientRateBurst int `json:"client_rate_burst,omitempty"`

	// NodeID is this node's own ID; tokens must name it as owner. CoreCount is the number of configured cores; the
	// default quorum is its majority. Both are optional for old files; without them every gate stays closed.
	NodeID    string `json:"node_id,omitempty"`
	CoreCount int    `json:"core_count,omitempty"`

	// Access is the cluster's access list; AccessAlways are the addresses served no matter what. Both are absent
	// until every core runs a version that has the list.
	Access       *access.Config `json:"access,omitempty"`
	AccessAlways []string       `json:"access_always,omitempty"`

	WatchOff     bool `json:"watch_off,omitempty"`
	WatchGraceMS int  `json:"watch_grace_ms,omitempty"`
	WatchMisses  int  `json:"watch_misses,omitempty"`

	ShadowOff bool `json:"shadow_off,omitempty"`

	// Flood report: 0 = default (4 requests per lease, burst 10, at least 60 per hour, suspicious over 3x and
	// heavy over 20x the budget).
	FloodOff          bool `json:"flood_off,omitempty"`
	FloodPerLease     int  `json:"flood_per_lease,omitempty"`
	FloodBurst        int  `json:"flood_burst,omitempty"`
	FloodFloorPerHour int  `json:"flood_floor_per_hour,omitempty"`
	FloodSuspect      int  `json:"flood_suspect,omitempty"`
	FloodHeavy        int  `json:"flood_heavy,omitempty"`

	// ServeDir holds the lease store of the scopes this relay answers itself.
	ServeDir string `json:"serve_dir,omitempty"`

	// LeaseSocket is where the daemon syncs the leases of locally answered scopes with the cluster; empty = no sync.
	LeaseSocket string `json:"lease_socket,omitempty"`
}

type ClientInterfaceConfig struct {
	// Name is the VLAN interface to bind, e.g. "ens19.200".
	Name string `json:"name"`

	// GIAddr is this node's own address on that VLAN -- in this project's
	// topology, the scope's already-assigned node_ip for this worker.
	GIAddr string `json:"giaddr"`

	// ServerIdentifier, when set, is what handleServerReply rewrites a reply's
	// option 54 (server identifier) to on its way to the real client.
	ServerIdentifier string `json:"server_identifier,omitempty"`

	// ServerAddr overrides Config.ServerAddr for this one client interface.
	ServerAddr string `json:"server_addr,omitempty"`

	// RateLimit/RateBurst override Config.RateLimit/RateBurst for this one
	// client interface.
	RateLimit int `json:"rate_limit,omitempty"`
	RateBurst int `json:"rate_burst,omitempty"`

	// Scope is the scope whose authority gates this interface. Empty means the
	// interface stays closed.
	Scope string `json:"scope,omitempty"`

	// LeaseSecs and PoolSize are the scope's lease time and number of pool addresses, for the flood report
	// (0 = 12 h / no VLAN check).
	LeaseSecs int `json:"lease_secs,omitempty"`
	PoolSize  int `json:"pool_size,omitempty"`

	// Network is the scope's subnet in CIDR form. The access list judges DHCP by the client's network, because a
	// DHCP client has no source address yet.
	Network string `json:"network,omitempty"`

	// Serve makes the relay answer this scope itself instead of forwarding it.
	Serve *dhcpserver.Scope `json:"serve,omitempty"`

	// Shadow lets the relay compute, next to the central server's answer, the answer its own server would give
	// for this scope and compare both; it never sends anything. Ignored where Serve is set.
	Shadow *dhcpserver.Scope `json:"shadow,omitempty"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	if len(c.ClientInterfaces) == 0 {
		return fmt.Errorf("client_interfaces must not be empty")
	}
	if c.ServerAddr == "" {
		return fmt.Errorf("server_addr is required")
	}
	if _, _, err := net.SplitHostPort(c.ServerAddr); err != nil {
		return fmt.Errorf("server_addr %q: %w", c.ServerAddr, err)
	}

	if c.RateLimit < 0 {
		return fmt.Errorf("rate_limit must not be negative")
	}
	for name, v := range map[string]int{"flood_per_lease": c.FloodPerLease, "flood_burst": c.FloodBurst, "flood_floor_per_hour": c.FloodFloorPerHour, "flood_suspect": c.FloodSuspect, "flood_heavy": c.FloodHeavy} {
		if v < 0 || v > 1_000_000 {
			return fmt.Errorf("%s must be between 0 (default) and 1000000", name)
		}
	}
	if c.WatchGraceMS < 0 || c.WatchMisses < 0 {
		return fmt.Errorf("watch_grace_ms and watch_misses must not be negative")
	}
	if shadow := c.shadowConfig(); shadow != nil {
		if err := shadow.Validate(); err != nil {
			return fmt.Errorf("shadow: %w", err)
		}
	}
	if serve := c.serveConfig(); serve != nil {
		if err := serve.Validate(); err != nil {
			return fmt.Errorf("serve: %w", err)
		}
	}
	if c.RateBurst < 0 {
		return fmt.Errorf("rate_burst must not be negative")
	}
	for name, v := range map[string]int{"pending_per_vlan": c.PendingPerVLAN, "client_rate_limit": c.ClientRateLimit, "client_rate_burst": c.ClientRateBurst} {
		if v < -1 {
			return fmt.Errorf("%s must be -1 (off), 0 (default) or positive", name)
		}
	}

	if c.CoreCount < 0 {
		return fmt.Errorf("core_count must not be negative")
	}
	if err := c.Access.Validate(); err != nil {
		return err
	}
	for _, a := range c.AccessAlways {
		if _, err := netip.ParseAddr(a); err != nil {
			return fmt.Errorf("access_always %q: %w", a, err)
		}
	}
	for _, ci := range c.ClientInterfaces {
		if ci.Network != "" {
			if _, err := netip.ParsePrefix(ci.Network); err != nil {
				return fmt.Errorf("client interface %s: network %q: %w", ci.Name, ci.Network, err)
			}
		}
	}

	seenNames := make(map[string]bool, len(c.ClientInterfaces))
	seenGIAddrs := make(map[string]string, len(c.ClientInterfaces))
	for _, ci := range c.ClientInterfaces {
		if ci.Name == "" {
			return fmt.Errorf("client interface entry has an empty name")
		}
		if seenNames[ci.Name] {
			return fmt.Errorf("client interface %q listed more than once", ci.Name)
		}
		seenNames[ci.Name] = true
		if ci.RateLimit < 0 {
			return fmt.Errorf("client interface %q: rate_limit must not be negative", ci.Name)
		}
		if ci.RateBurst < 0 {
			return fmt.Errorf("client interface %q: rate_burst must not be negative", ci.Name)
		}

		ip := net.ParseIP(ci.GIAddr)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("client interface %q: giaddr %q is not a valid IPv4 address", ci.Name, ci.GIAddr)
		}
		if ip.IsUnspecified() {
			return fmt.Errorf("client interface %q: giaddr must not be 0.0.0.0", ci.Name)
		}
		if other, dup := seenGIAddrs[ip.String()]; dup {
			return fmt.Errorf("giaddr %s used by both %q and %q", ip.String(), other, ci.Name)
		}
		seenGIAddrs[ip.String()] = ci.Name

		if ci.ServerAddr != "" {
			if _, _, err := net.SplitHostPort(ci.ServerAddr); err != nil {
				return fmt.Errorf("client interface %q: server_addr %q: %w", ci.Name, ci.ServerAddr, err)
			}
		}

		if ci.ServerIdentifier != "" {
			sid := net.ParseIP(ci.ServerIdentifier)
			if sid == nil || sid.To4() == nil {
				return fmt.Errorf("client interface %q: server_identifier %q is not a valid IPv4 address", ci.Name, ci.ServerIdentifier)
			}
			if sid.IsUnspecified() {
				return fmt.Errorf("client interface %q: server_identifier must not be 0.0.0.0", ci.Name)
			}
		}
	}
	return nil
}

// serveConfig collects the locally served scopes; nil when there are none. Each scope is bound to its
// interface and named like the relay's scope.
func (c *Config) serveConfig() *dhcpserver.Config {
	return c.scopesOf(func(ci ClientInterfaceConfig) *dhcpserver.Scope { return ci.Serve })
}

// shadowConfig collects the shadowed scopes (never ones served locally), with probing off; nil when there are
// none or shadow_off is set.
func (c *Config) shadowConfig() *dhcpserver.Config {
	if c.ShadowOff {
		return nil
	}
	out := c.scopesOf(func(ci ClientInterfaceConfig) *dhcpserver.Scope {
		if ci.Serve != nil {
			return nil
		}
		return ci.Shadow
	})
	if out != nil {
		for i := range out.Scopes {
			out.Scopes[i].Probe = dhcpserver.ProbeOff
			out.Scopes[i].ProbeExempt = nil
			for j := range out.Scopes[i].Reservations {
				out.Scopes[i].Reservations[j].Probe = ""
			}
		}
	}
	return out
}

func (c *Config) scopesOf(pick func(ClientInterfaceConfig) *dhcpserver.Scope) *dhcpserver.Config {
	var out dhcpserver.Config
	for _, ci := range c.ClientInterfaces {
		sc := pick(ci)
		if sc == nil {
			continue
		}
		s := *sc
		s.Reservations = slices.Clone(sc.Reservations)
		s.Name, s.Interface = ci.Scope, ci.Name
		if s.Name == "" {
			s.Name = ci.Name
		}
		out.Scopes = append(out.Scopes, s)
	}
	if len(out.Scopes) == 0 {
		return nil
	}
	return &out
}
