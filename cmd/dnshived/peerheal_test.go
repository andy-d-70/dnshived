// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/identity"
)

func healCfg() *config.Cluster {
	return &config.Cluster{ClusterID: "c1", ControlAddr: "10.0.0.26:9443", Peers: []string{"10.0.0.51:9443", "10.0.0.55:9443"}}
}

func healStates(staleRole string) []cluster.PeerState {
	stale := cluster.PeerState{Addr: "10.0.0.55:9443"}
	if staleRole != "" {
		stale.Identity = &identity.Identity{Role: staleRole}
	}
	return []cluster.PeerState{{Addr: "10.0.0.51:9443", Reachable: true}, stale}
}

func TestChoosePeerHeal(t *testing.T) {
	good := peerReport{ClusterID: "c1", Role: "core-1", Peers: []string{"10.0.0.51:9443", "10.0.0.26:9443"}}
	answering := map[string]peerReport{"10.0.0.51:9443": {ClusterID: "c1", Role: "core-2", Peers: []string{"10.0.0.26:9443", "10.0.0.52:9443"}}}
	askWith := func(r peerReport, err error) func(string) (peerReport, error) {
		return func(addr string) (peerReport, error) {
			if addr != "10.0.0.52:9443" {
				t.Fatalf("asked %s", addr)
			}
			return r, err
		}
	}
	cases := []struct {
		name      string
		states    []cluster.PeerState
		answering map[string]peerReport
		cand      peerReport
		err       error
		want      string
	}{
		{"replaced core-1 is exchanged", healStates("core-1"), answering, good, nil, ""},
		{"unknown old role is fine", healStates(""), answering, good, nil, ""},
		{"nothing stale", nil, answering, good, nil, "-"},
		{"two stale", healStates("core-1"), nil, good, nil, "only one entry"},
		{"nobody answers", healStates("core-1"), map[string]peerReport{}, good, nil, "no configured peer answers"},
		{"no new address listed", healStates("core-1"), map[string]peerReport{"10.0.0.51:9443": {ClusterID: "c1", Role: "core-2", Peers: []string{"10.0.0.26:9443", "10.0.0.55:9443"}}}, good, nil, "list no new address"},
		{"candidate silent", healStates("core-1"), answering, good, errors.New("refused"), "does not answer"},
		{"other cluster", healStates("core-1"), answering, peerReport{ClusterID: "x", Role: "core-1", Peers: good.Peers}, nil, "another cluster"},
		{"not a core", healStates("core-1"), answering, peerReport{ClusterID: "c1", Role: "probe", Peers: good.Peers}, nil, "not a core"},
		{"role taken", healStates("core-1"), answering, peerReport{ClusterID: "c1", Role: "core-2", Peers: good.Peers}, nil, "already holds"},
		{"own role", healStates(""), answering, peerReport{ClusterID: "c1", Role: "core-3", Peers: good.Peers}, nil, "already holds"},
		{"role differs from the old one", healStates("core-1"), answering, peerReport{ClusterID: "c1", Role: "core-2x", Peers: good.Peers}, nil, "not a core"},
		{"does not list this core", healStates("core-1"), answering, peerReport{ClusterID: "c1", Role: "core-1", Peers: []string{"10.0.0.51:9443"}}, nil, "does not list this core"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stale := []string{"10.0.0.55:9443"}
			switch tc.name {
			case "nothing stale":
				stale = nil
			case "two stale":
				stale = []string{"10.0.0.51:9443", "10.0.0.55:9443"}
			}
			oldAddr, newAddr, why := choosePeerHeal(healCfg(), "core-3", stale, tc.states, tc.answering, askWith(tc.cand, tc.err))
			switch tc.want {
			case "":
				if oldAddr != "10.0.0.55:9443" || newAddr != "10.0.0.52:9443" || why != "" {
					t.Fatalf("got %q -> %q (%s)", oldAddr, newAddr, why)
				}
			case "-":
				if oldAddr != "" || why != "" {
					t.Fatalf("got %q -> %q (%s)", oldAddr, newAddr, why)
				}
			default:
				if oldAddr != "" || !strings.Contains(why, tc.want) {
					t.Fatalf("got %q -> %q, why %q, want %q", oldAddr, newAddr, why, tc.want)
				}
			}
		})
	}
}

func TestChoosePeerHeal_OldRoleMustMatch(t *testing.T) {
	answering := map[string]peerReport{"10.0.0.51:9443": {ClusterID: "c1", Role: "core-2", Peers: []string{"10.0.0.52:9443"}}}
	cfg := healCfg()
	_, _, why := choosePeerHeal(cfg, "core-1", []string{"10.0.0.55:9443"}, healStates("core-3"), answering, func(string) (peerReport, error) {
		return peerReport{ClusterID: "c1", Role: "core-1x", Peers: []string{"10.0.0.26:9443"}}, nil
	})
	if !strings.Contains(why, "not a core") {
		t.Fatal(why)
	}
	_, _, why = choosePeerHeal(cfg, "core-2x", []string{"10.0.0.55:9443"}, healStates("core-3"), map[string]peerReport{"10.0.0.51:9443": {ClusterID: "c1", Role: "core-2", Peers: []string{"10.0.0.52:9443"}}}, func(string) (peerReport, error) {
		return peerReport{ClusterID: "c1", Role: "core-1", Peers: []string{"10.0.0.26:9443"}}, nil
	})
	if !strings.Contains(why, "was core-3") {
		t.Fatal(why)
	}
}

func TestReportFromStatus(t *testing.T) {
	r := reportFromStatus(map[string]any{"cluster_id": "c1", "role": "core-2", "peers_visible": []any{"a:1"}, "peers_unreachable": []any{"b:1", "a:1", 3}})
	if r.ClusterID != "c1" || r.Role != "core-2" || !slices.Equal(r.Peers, []string{"a:1", "b:1"}) {
		t.Fatalf("%+v", r)
	}
}

func TestHealPeerInConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cluster.json")
	cfg := &config.Cluster{
		SchemaVersion: 2, ClusterID: "c", NodeID: "n", Role: "core-3", DataDir: t.TempDir(),
		PSK:          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		ControlAddr:  "10.0.0.26:9443",
		Peers:        []string{"10.0.0.51:9443", "10.0.0.55:9443"},
		TrustedHosts: []string{"10.0.0.26", "10.0.0.51", "10.0.0.55"},
		Scopes:       map[string]config.ScopeConfig{},
	}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	hosts, err := healPeerInConfig(path, "10.0.0.55:9443", "10.0.0.52:9443")
	if err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Peers, []string{"10.0.0.51:9443", "10.0.0.52:9443"}) || !slices.Equal(got.TrustedHosts, []string{"10.0.0.26", "10.0.0.51", "10.0.0.52"}) || !slices.Equal(hosts, got.TrustedHosts) {
		t.Fatalf("peers %v hosts %v", got.Peers, got.TrustedHosts)
	}
	if _, err := healPeerInConfig(path, "10.0.0.55:9443", "10.0.0.52:9443"); err == nil {
		t.Fatal("a second exchange on a changed list must be refused")
	}
}

func TestStalePeers_CountsNeverReachedAndResets(t *testing.T) {
	peers := []string{"a:1", "b:1"}
	down := map[string]time.Time{}
	t0 := time.Unix(1000, 0)
	states := []cluster.PeerState{{Addr: "a:1", Reachable: true}, {Addr: "b:1"}, {Addr: "x:1"}}
	if got := stalePeers(peers, states, down, t0); len(got) != 0 {
		t.Fatalf("first sight is not stale: %v", got)
	}
	if got := stalePeers(peers, states, down, t0.Add(peerHealDownAfter-time.Second)); len(got) != 0 {
		t.Fatalf("too early: %v", got)
	}
	if got := stalePeers(peers, states, down, t0.Add(peerHealDownAfter)); !slices.Equal(got, []string{"b:1"}) {
		t.Fatalf("got %v", got)
	}
	states[1].Reachable = true
	stalePeers(peers, states, down, t0.Add(3*time.Minute))
	states[1].Reachable = false
	if got := stalePeers(peers, states, down, t0.Add(4*time.Minute)); len(got) != 0 {
		t.Fatalf("a peer that answered in between starts over: %v", got)
	}
}

func TestHealPeerInConfig_OlderErrorElsewhereDoesNotBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cluster.json")
	cfg := &config.Cluster{
		SchemaVersion: 2, ClusterID: "c", NodeID: "n", Role: "core-3", DataDir: t.TempDir(),
		PSK:           "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
		ControlAddr:   "10.0.0.26:9443",
		Peers:         []string{"10.0.0.51:9443", "10.0.0.55:9443"},
		TrustedHosts:  []string{"10.0.0.26", "10.0.0.51", "10.0.0.55"},
		Scopes:        map[string]config.ScopeConfig{},
		ScopeDefaults: &config.ScopeDefaults{NodeIPSuffixes: map[string]string{"core-1": "55", "core-2": "55", "core-3": "26"}},
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(path, raw, 0o640); err != nil {
		t.Fatal(err)
	}
	if cfg.ValidateExtended().OK() {
		t.Fatal("the fixture must carry an older validation error")
	}
	if _, err := healPeerInConfig(path, "10.0.0.55:9443", "10.0.0.52:9443"); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Peers, []string{"10.0.0.51:9443", "10.0.0.52:9443"}) {
		t.Fatalf("peers %v", got.Peers)
	}
}
