// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dhcprelay"
	"dnshived/internal/dhcpserver"
)

func servingCluster(mutate func(sc *config.ScopeConfig, c *config.Cluster)) config.Cluster {
	sc := config.ScopeConfig{
		Parent: "ens19", VLANID: 42, VIP: "192.168.10.1/24", NodeIP: "192.168.10.22/24",
		DHCPRange: [2]string{"192.168.10.100", "192.168.10.200"}, Gateway: "192.168.10.254",
		ClientDNSServer: "192.168.10.1, 192.168.10.2", DHCPLocalServer: true,
		Reservations: []config.Reservation{{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.10.50", ClientID: "01aabbccddee01"}},
	}
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{}}
	if mutate != nil {
		mutate(&sc, &c)
	}
	c.Scopes["office"] = sc
	return c
}

func TestServeScope(t *testing.T) {
	s, why := serveScope(servingCluster(nil), "office", Options{})
	if s == nil {
		t.Fatalf("refused: %s", why)
	}
	if s.ServerID != netip.MustParseAddr("192.168.10.1") || s.Subnet != netip.MustParsePrefix("192.168.10.0/24") {
		t.Fatalf("server id %v subnet %v: the server id must be the VIP", s.ServerID, s.Subnet)
	}
	if s.RangeStart.String() != "192.168.10.100" || s.RangeEnd.String() != "192.168.10.200" || s.Routers[0].String() != "192.168.10.254" {
		t.Fatal("range or router not taken from the scope")
	}
	if len(s.DNSServers) != 2 || time.Duration(s.LeaseTime) != 12*time.Hour {
		t.Fatalf("dns %v lease %v", s.DNSServers, time.Duration(s.LeaseTime))
	}
	if len(s.Reservations) != 1 || s.Reservations[0].ClientID != "01aabbccddee01" {
		t.Fatal("reservations not converted")
	}
	if s.Probe != "" || s.Authoritative {
		t.Fatal("defaults: probe automatic, not authoritative (like the central dnsmasq today)")
	}
}

func TestServeScope_Settings(t *testing.T) {
	yes := true
	s, why := serveScope(servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) {
		sc.DHCPNoPing, sc.DHCPAuthoritative, sc.DHCPLeaseTime = true, &yes, "14d"
	}), "office", Options{})
	if s == nil {
		t.Fatal(why)
	}
	if s.Probe != dhcpserver.ProbeOff || !s.Authoritative {
		t.Fatal("dhcp_no_ping must switch probing off, dhcp_authoritative must carry over")
	}
	if time.Duration(s.LeaseTime) != 14*24*time.Hour || time.Duration(s.MaxLease) != 14*24*time.Hour {
		t.Fatal("a scope lease longer than the default maximum raises the maximum")
	}
}

func TestServeScope_Refused(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(sc *config.ScopeConfig, c *config.Cluster)
		why    string
	}{
		{name: "more than one core", mutate: func(_ *config.ScopeConfig, c *config.Cluster) { c.Peers = []string{"10.0.0.2:9443"} }, why: "more than one core"},
		{name: "custom options", mutate: func(sc *config.ScopeConfig, _ *config.Cluster) {
			sc.DHCPOptions = []string{"option:ntp-server,10.0.0.1"}
		}, why: "custom DHCP options"},
		{name: "default options of the cluster", mutate: func(_ *config.ScopeConfig, c *config.Cluster) { c.DefaultDHCPOptions = []string{"42,10.0.0.1"} }, why: "custom DHCP options"},
		{name: "infinite lease", mutate: func(sc *config.ScopeConfig, _ *config.Cluster) { sc.DHCPLeaseTime = "infinite" }, why: "infinite"},
		{name: "incomplete scope", mutate: func(sc *config.ScopeConfig, _ *config.Cluster) { sc.Gateway = "" }, why: "not complete"},
		{name: "DNS server name", mutate: func(sc *config.ScopeConfig, _ *config.Cluster) { sc.ClientDNSServer = "dns.example" }, why: "not an address"},
		{name: "reservation outside the subnet", mutate: func(sc *config.ScopeConfig, _ *config.Cluster) {
			sc.Reservations = []config.Reservation{{MAC: "aa:bb:cc:dd:ee:02", IP: "10.9.9.9"}}
		}, why: "not a host address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, why := serveScope(servingCluster(tt.mutate), "office", Options{})
			if s != nil || !strings.Contains(why, tt.why) {
				t.Fatalf("got scope %v, reason %q; want refusal containing %q", s != nil, why, tt.why)
			}
		})
	}
}

func TestRenderRelayConfig_ServeOnlyWithSwitch(t *testing.T) {
	cfg, err := RenderRelayConfig(servingCluster(nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientInterfaces[0].Serve == nil {
		t.Fatal("a convertible scope with the switch must be served locally")
	}
	off := servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) { sc.DHCPLocalServer = false })
	if cfg, _ := RenderRelayConfig(off, ""); cfg.ClientInterfaces[0].Serve != nil {
		t.Fatal("without the switch nothing changes")
	}
	multi := servingCluster(func(_ *config.ScopeConfig, c *config.Cluster) { c.Peers = []string{"10.0.0.2:9443"} })
	if cfg, _ := RenderRelayConfig(multi, ""); cfg.ClientInterfaces[0].Serve != nil {
		t.Fatal("a multi-core cluster must keep forwarding until leases are replicated")
	}
	if st := LocalServeStatus(multi, Options{}); !strings.Contains(st["office"], "more than one core") {
		t.Fatalf("status %v", st)
	}
}

func TestParseLeaseTime(t *testing.T) {
	tests := map[string]time.Duration{"3600": time.Hour, "45m": 45 * time.Minute, "12h": 12 * time.Hour, "2d": 48 * time.Hour, "1w": 7 * 24 * time.Hour, "90s": 90 * time.Second, " 24H ": 24 * time.Hour}
	for in, want := range tests {
		if got, err := parseLeaseTime(in); err != nil || got != want {
			t.Errorf("parseLeaseTime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "infinite", "0", "h", "12x", "-5m", "99999999999"} {
		if _, err := parseLeaseTime(bad); err == nil {
			t.Errorf("parseLeaseTime(%q) must fail", bad)
		}
	}
}

func TestRenderRelayConfig_LeaseSyncLiftsGuard(t *testing.T) {
	multi := servingCluster(func(_ *config.ScopeConfig, c *config.Cluster) { c.Peers = []string{"10.0.0.2:9443"} })
	cfg, err := RenderRelayConfigWith(multi, "", Options{LeaseSync: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientInterfaces[0].Serve == nil || cfg.LeaseSocket == "" {
		t.Fatal("with replicating leases a multi-core cluster may answer locally and the relay gets the lease socket")
	}
	if st := LocalServeStatus(multi, Options{LeaseSync: true}); st["office"] != "" {
		t.Fatalf("status %v", st)
	}
	if cfg, _ := RenderRelayConfig(multi, ""); cfg.LeaseSocket != "" || cfg.ClientInterfaces[0].Serve != nil {
		t.Fatal("without lease sync nothing changes")
	}
}

func TestWriteRelayConfig_KeepsWatchSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := WriteRelayConfig(path, servingCluster(nil), ""); err != nil {
		t.Skipf("write needs the relay group on this host: %v", err)
	}
	b, _ := os.ReadFile(path)
	var c dhcprelay.Config
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.WatchOff, c.WatchGraceMS, c.WatchMisses = true, 6000, 3
	c.FloodOff, c.FloodPerLease, c.FloodBurst, c.FloodFloorPerHour, c.FloodSuspect, c.FloodHeavy = true, 5, 11, 30, 4, 25
	b, _ = json.Marshal(c)
	if err := os.WriteFile(path, b, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := WriteRelayConfig(path, servingCluster(nil), ""); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	var got dhcprelay.Config
	_ = json.Unmarshal(b, &got)
	if !got.WatchOff || got.WatchGraceMS != 6000 || got.WatchMisses != 3 {
		t.Fatalf("hand-set watch settings must survive a re-render: %+v", got)
	}
	if !got.FloodOff || got.FloodPerLease != 5 || got.FloodBurst != 11 || got.FloodFloorPerHour != 30 || got.FloodSuspect != 4 || got.FloodHeavy != 25 {
		t.Fatalf("hand-set flood settings must survive a re-render: %+v", got)
	}
}

func TestRenderRelayConfig_FloodInputs(t *testing.T) {
	cfg, err := RenderRelayConfig(servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) { sc.DHCPLocalServer = false }), "")
	if err != nil {
		t.Fatal(err)
	}
	if ci := cfg.ClientInterfaces[0]; ci.LeaseSecs != 12*3600 || ci.PoolSize != 101 {
		t.Fatalf("every scope carries its lease time and pool size: %d s, %d", ci.LeaseSecs, ci.PoolSize)
	}
	inf := servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) { sc.DHCPLeaseTime = "infinite"; sc.DHCPLocalServer = false })
	if cfg, _ := RenderRelayConfig(inf, ""); cfg.ClientInterfaces[0].LeaseSecs != 0 {
		t.Fatal("an infinite lease leaves the relay's default")
	}
}
