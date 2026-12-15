// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
		{name: "an option the server sets itself", mutate: func(sc *config.ScopeConfig, _ *config.Cluster) {
			sc.DHCPOptions = []string{"54,10.0.0.2"}
		}, why: "set by the server"},
		{name: "bad reservation lease", mutate: func(sc *config.ScopeConfig, _ *config.Cluster) { sc.Reservations[0].LeaseTime = "x" }, why: "reservation"},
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
		if got, err := ParseLeaseTime(in); err != nil || got != want {
			t.Errorf("ParseLeaseTime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if got, err := ParseLeaseTime("infinite"); err != nil || got != time.Duration(dhcpserver.InfiniteLease) {
		t.Errorf("ParseLeaseTime(infinite) = %v, %v", got, err)
	}
	for _, bad := range []string{"", "0", "h", "12x", "-5m", "99999999999"} {
		if _, err := ParseLeaseTime(bad); err == nil {
			t.Errorf("ParseLeaseTime(%q) must fail", bad)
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
	c.ShadowOff = true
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
	if !got.ShadowOff {
		t.Fatal("shadow_off survives a re-render")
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
	inf := servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) {
		sc.DHCPLeaseTime = "infinite"
		sc.DHCPLocalServer = false
	})
	if cfg, _ := RenderRelayConfig(inf, ""); cfg.ClientInterfaces[0].LeaseSecs != 0 {
		t.Fatal("an infinite lease leaves the relay's default")
	}
}

func TestServeScope_ConvertsOptions(t *testing.T) {
	c := servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) {
		sc.DHCPOptions = []string{"option:ntp-server,10.0.0.1,10.0.0.2", "6,1.1.1.1", "252,http://wpad.corp.local/wpad.dat"}
	})
	s, why := serveScope(c, "office", Options{})
	if s == nil {
		t.Fatalf("refused: %s", why)
	}
	want := map[uint8]string{42: "0a0000010a000002", 6: "01010101", 252: "687474703a2f2f777061642e636f72702e6c6f63616c2f777061642e646174"}
	if len(s.Options) != len(want) {
		t.Fatalf("options %+v", s.Options)
	}
	for _, o := range s.Options {
		if want[o.Code] != o.Hex {
			t.Errorf("option %d = %s, want %s", o.Code, o.Hex, want[o.Code])
		}
	}
	d := servingCluster(func(_ *config.ScopeConfig, cl *config.Cluster) {
		cl.DefaultDHCPOptions = []string{"option:domain-search,corp.local"}
	})
	if s, why := serveScope(d, "office", Options{}); s == nil || len(s.Options) != 1 || s.Options[0].Code != 119 {
		t.Fatalf("the cluster's default options are converted too: %v %q", s, why)
	}
}

func TestServeScope_InfiniteLeases(t *testing.T) {
	s, why := serveScope(servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) { sc.DHCPLeaseTime = "infinite" }), "office", Options{})
	if s == nil || s.LeaseTime != dhcpserver.InfiniteLease || time.Duration(s.MaxLease) != dhcpserver.DefaultMaxLease {
		t.Fatalf("an infinite scope lease is served, the limit for client requests stays: %v %q", s, why)
	}
	s, why = serveScope(servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) { sc.Reservations[0].LeaseTime = "infinite" }), "office", Options{})
	if s == nil || s.Reservations[0].LeaseTime != dhcpserver.InfiniteLease || time.Duration(s.LeaseTime) != 12*time.Hour {
		t.Fatalf("the reservation gets its infinite lease, the scope keeps its own: %v %q", s, why)
	}
	s, _ = serveScope(servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) { sc.Reservations[0].LeaseTime = "10d" }), "office", Options{})
	if s == nil || time.Duration(s.Reservations[0].LeaseTime) != 240*time.Hour || time.Duration(s.MaxLease) != 240*time.Hour {
		t.Fatalf("a long reservation lease raises the limit like a long scope lease: %v", s)
	}
}

func TestRenderRelayConfig_Shadow(t *testing.T) {
	off := servingCluster(func(sc *config.ScopeConfig, c *config.Cluster) {
		sc.DHCPLocalServer = false
		c.Peers = []string{"10.0.0.2:9443"}
	})
	cfg, err := RenderRelayConfig(off, "")
	if err != nil {
		t.Fatal(err)
	}
	if ci := cfg.ClientInterfaces[0]; ci.Serve != nil || ci.Shadow == nil {
		t.Fatal("a forwarded, convertible scope is shadowed, on several cores too (the shadow sends nothing)")
	}
	cfg, _ = RenderRelayConfig(servingCluster(nil), "")
	if ci := cfg.ClientInterfaces[0]; ci.Serve == nil || ci.Shadow != nil {
		t.Fatal("a locally served scope is not shadowed")
	}
	tagged := servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) {
		sc.DHCPLocalServer = false
		sc.DHCPOptions = []string{"54,10.0.0.2"}
	})
	if cfg, _ := RenderRelayConfig(tagged, ""); cfg.ClientInterfaces[0].Shadow != nil {
		t.Fatal("a scope the own server cannot answer is not shadowed")
	}
}

func TestServeScope_OptionsAsDnsmasqApplies(t *testing.T) {
	c := servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) {
		sc.DHCPOptions = []string{
			"3", "option:ntp-server,10.0.0.1", "option:ntp-server,10.0.0.2", "tag:printers,42,10.9.9.9",
			"vendor:MSFT,2,1i", "vendor:MSFT,1,1b", "tag:known,42,10.0.0.3",
		}
	})
	cfg, err := RenderRelayConfig(c, "")
	if err != nil {
		t.Fatal(err)
	}
	sc := cfg.ClientInterfaces[0].Serve
	if sc == nil {
		t.Fatalf("not served: %v", LocalServeStatus(c, Options{}))
	}
	if len(sc.Routers) != 0 {
		t.Fatalf("a bare 3 removes the router: %v", sc.Routers)
	}
	var got []string
	for _, o := range sc.Options {
		got = append(got, fmt.Sprintf("%d %s %s %s", o.Code, o.Hex, o.VendorClass, o.Known))
	}
	want := []string{"42 0a000002  ", "43 020400000001010101ff MSFT ", "42 0a000003  yes"}
	if !slices.Equal(got, want) {
		t.Fatalf("options %q, want %q", got, want)
	}
}

// node_ip is each core's own and filled in after the commit, so a scope that is being added has none yet.
func TestServeCheckNewScopeWithoutNodeIP(t *testing.T) {
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{"new": {Parent: "eth0", VLANID: 10, VIP: "192.0.2.254/24",
		Gateway: "192.0.2.1", DHCPRange: [2]string{"192.0.2.100", "192.0.2.200"}}}}
	if why := ServeCheck(c, "new"); why != "" {
		t.Fatalf("refused: %s", why)
	}
	if c.Scopes["new"].NodeIP != "" {
		t.Fatal("the check must not change the configuration")
	}
}

func TestServeScope_Option252WithTheOptionPrefixIsTheURLByteForByte(t *testing.T) {
	c := servingCluster(func(sc *config.ScopeConfig, _ *config.Cluster) {
		sc.DHCPOptions = []string{"option:252,http://wpad.example.lan/wpad.dat"}
	})
	s, why := serveScope(c, "office", Options{})
	if s == nil || len(s.Options) != 1 {
		t.Fatalf("refused or dropped: %v %q", s, why)
	}
	want := "687474703a2f2f777061642e6578616d706c652e6c616e2f777061642e646174"
	if s.Options[0].Code != 252 || s.Options[0].Hex != want {
		t.Fatalf("option %d = %s, want %s", s.Options[0].Code, s.Options[0].Hex, want)
	}
}
