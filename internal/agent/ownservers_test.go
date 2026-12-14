// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"dnshived/internal/config"
	"dnshived/internal/daemonstatus"
	"dnshived/internal/helper"
	"dnshived/internal/relayrender"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/leasesync"
)

func TestMergeLeaseFile(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	old := "duid 00:01\n2000 02:00:00:00:00:01 10.0.0.1 old 01:aa\n5000 02:00:00:00:00:02 10.0.0.2 keep *\n"
	got := mergeLeaseFile(old, []leasesync.SyncedLease{
		{MAC: "02:00:00:00:00:0A", IP: "10.0.0.1", Hostname: "new", ExpiresAt: 3000},
		{MAC: "02:00:00:00:00:0b", IP: "10.0.0.2", Hostname: "shorter", ExpiresAt: 3000},
		{MAC: "02:00:00:00:00:0c", IP: "10.0.0.3", Hostname: "evil\nname", ExpiresAt: 0},
		{MAC: "02:00:00:00:00:0d", IP: "10.0.0.4", ExpiresAt: 900},
		{MAC: "not a mac", IP: "10.0.0.5", ExpiresAt: 3000},
	}, now)
	want := "duid 00:01\n3000 02:00:00:00:00:0a 10.0.0.1 new *\n5000 02:00:00:00:00:02 10.0.0.2 keep *\n0 02:00:00:00:00:0c 10.0.0.3 * *\n"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if mergeLeaseFile("", nil, now) != "" {
		t.Fatal("nothing to write stays empty")
	}
}

func TestDNSRelayUpstreams(t *testing.T) {
	old := dnsRelayStatsPath
	t.Cleanup(func() { dnsRelayStatsPath = old })
	dnsRelayStatsPath = filepath.Join(t.TempDir(), "stats.json")
	if dnsRelayUpstreams() != nil {
		t.Fatal("no file, no claim")
	}
	for content, want := range map[string]string{
		`{"queries":5}`:                  "nil",
		`{"upstreams":[]}`:               "[]",
		`{"upstreams":["192.0.2.1#54"]}`: "[192.0.2.1#54]",
		`{"upstreams":`:                  "nil",
	} {
		if err := os.WriteFile(dnsRelayStatsPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got := "nil"
		if u := dnsRelayUpstreams(); u != nil {
			got = fmt.Sprint(u)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", content, got, want)
		}
	}
}

// The helper's scoped stop refuses instances that are not scopes, so a central instance is stopped unscoped.
func TestRetireDnsmasqStopsACentralInstance(t *testing.T) {
	sock, requests := startBatchHelper(t, false, "")
	a := newTestAgent("psk", nil)
	a.SetHelper(helper.NewClient(sock))
	a.unitsOnce.Do(func() {})
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
		return map[string]daemonstatus.Status{"dnshived-dnsmasq@core-dns.service": {ActiveState: "active"}}
	})
	hash := "x"
	if err := a.retireDnsmasq("core-dns", &hash); err != nil {
		t.Fatal(err)
	}
	got := requests()
	if len(got) != 1 || got[0].Command != "stop-dnsmasq-unscoped" || got[0].Scope != "core-dns" || hash != "" {
		t.Fatalf("%+v, hash %q", got, hash)
	}
}

// A host that never got dnsmasq must not try to start it while the relays are still coming up.
func TestOwnServersWithoutDnsmasqNeverStartsIt(t *testing.T) {
	old := dnsmasqMissing
	t.Cleanup(func() { dnsmasqMissing = old })
	a := newTestAgent("psk", map[string]config.ScopeConfig{"lan": {VLANID: 10}})
	a.unitsOnce.Do(func() {})
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status { return nil })

	dnsmasqMissing = func() bool { return true }
	a.SetOwnServers(true)
	if !a.dnsmasqDNSUnneeded() || !a.dnsmasqDHCPUnneeded() {
		t.Fatal("there is no dnsmasq to start")
	}
	a.SetOwnServers(false)
	if a.dnsmasqDNSUnneeded() || a.dnsmasqDHCPUnneeded() {
		t.Fatal("a cluster that uses dnsmasq must keep reporting that it is needed")
	}
	dnsmasqMissing = func() bool { return false }
	a.SetOwnServers(true)
	if a.dnsmasqDNSUnneeded() || a.dnsmasqDHCPUnneeded() {
		t.Fatal("an installed dnsmasq serves until the relays have taken over")
	}
}

// Without a scope no relay is started, so waiting for one would keep dnsmasq for good.
func TestOwnServersWithNoScopeRetiresDnsmasq(t *testing.T) {
	old := dnsmasqMissing
	t.Cleanup(func() { dnsmasqMissing = old })
	dnsmasqMissing = func() bool { return false }
	for name, scopes := range map[string]map[string]config.ScopeConfig{
		"no scope":            nil,
		"only a disabled one": {"lan": {VLANID: 10, DNSMasqDisabled: true}},
	} {
		a := newTestAgent("psk", scopes)
		a.SetOwnServers(true)
		if !a.dnsmasqDNSUnneeded() || !a.dnsmasqDHCPUnneeded() {
			t.Errorf("%s: dnsmasq serves nothing and must stop", name)
		}
		a.SetOwnServers(false)
		if a.dnsmasqDNSUnneeded() || a.dnsmasqDHCPUnneeded() {
			t.Errorf("%s: a cluster that uses dnsmasq keeps it", name)
		}
	}
}

// A relay from before an upgrade writes the old statistics file; the new one is preferred as soon as it exists.
func TestDNSRelayStatsFile(t *testing.T) {
	cur, old := dnsRelayStatsPath, dnsRelayStatsOldPath
	t.Cleanup(func() { dnsRelayStatsPath, dnsRelayStatsOldPath = cur, old })
	dir := t.TempDir()
	dnsRelayStatsPath, dnsRelayStatsOldPath = filepath.Join(dir, "new.json"), filepath.Join(dir, "old.json")
	if got := DNSRelayStatsFile(); got != dnsRelayStatsOldPath {
		t.Errorf("without the new file: %s", got)
	}
	if err := os.WriteFile(dnsRelayStatsPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DNSRelayStatsFile(); got != dnsRelayStatsPath {
		t.Errorf("with the new file: %s", got)
	}
}

// With own_servers on, the relay's configuration must have the relay answer every scope itself: otherwise it
// forwards to a dnsmasq that has been stopped and no client gets an address.
func TestOwnServersRelayAnswersEveryScope(t *testing.T) {
	scopes := map[string]config.ScopeConfig{"lan": {
		Parent: "ens19", VLANID: 10, VIP: "192.0.2.254/24", NodeIP: "192.0.2.2/24", Gateway: "192.0.2.1",
		DHCPRange: [2]string{"192.0.2.100", "192.0.2.200"},
	}}
	a := newTestAgent("psk", scopes)
	a.SetOwnServers(true)
	a.SetLeaseSync(true)
	cluster := a.relayCluster(scopes)
	opts := a.relayOptions(cluster)
	cfg, err := relayrender.RenderRelayConfigWith(cluster, relayrender.DefaultServerAddr, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ClientInterfaces) != 1 || cfg.ClientInterfaces[0].Serve == nil {
		t.Fatalf("the relay does not answer the scope itself: %+v", cfg.ClientInterfaces)
	}
	a.noteDHCPCoverage(cluster, opts)
	if !a.dhcpAllOwn.Load() {
		t.Error("every scope is answered, dnsmasq is not needed")
	}
	cluster.OwnServers = false
	a.noteDHCPCoverage(cluster, opts)
	if a.dhcpAllOwn.Load() {
		t.Error("a configuration that leaves a scope to dnsmasq must keep dnsmasq")
	}
}
