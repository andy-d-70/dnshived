// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"dnshived/internal/activation"
	"dnshived/internal/config"
)

func TestAutoOwnServersStep(t *testing.T) {
	t.Cleanup(func() { leasePrepare.Store(false) })
	core := func(edit func(*config.Cluster)) *config.Cluster {
		c := &config.Cluster{Role: config.RoleCore1}
		if edit != nil {
			edit(c)
		}
		return c
	}
	for _, tt := range []struct {
		name            string
		cfg             *config.Cluster
		old, follower   bool
		noStore         bool
		commitErr       error
		prepare, commit bool
		waits           string
	}{
		{name: "switches", cfg: core(nil), prepare: true, commit: true},
		{name: "already on", cfg: core(func(c *config.Cluster) { c.OwnServers = true })},
		{name: "an old core", cfg: core(nil), old: true, waits: "core-2"},
		{name: "switched off by the operator", cfg: core(func(c *config.Cluster) { c.KeepDnsmasq = true }), prepare: true},
		{name: "another core leads", cfg: core(nil), follower: true, prepare: true},
		{name: "no lease store", cfg: core(nil), noStore: true, prepare: true, waits: "not open"},
		{name: "refused", cfg: core(nil), commitErr: errors.New("not copied"), prepare: true, commit: true, waits: "not copied"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			leasePrepare.Store(false)
			committed, events := false, 0
			s := &autoOwnServers{
				versions: func() activation.Result {
					return activation.Result{Active: !tt.old, Blocking: []activation.Blocker{{Name: "core-2", Reason: "older"}}}
				},
				leader: func() (bool, string) {
					return !tt.follower && !tt.noStore, map[bool]string{true: "not open"}[tt.noStore]
				},
				commit: func() error { committed = true; return tt.commitErr },
				event:  func(string) { events++ },
			}
			why := s.step(tt.cfg)
			if (tt.waits == "") != (why == "") || !strings.Contains(why, tt.waits) {
				t.Errorf("waits for %q, want %q", why, tt.waits)
			}
			if leasePrepare.Load() != tt.prepare || committed != tt.commit {
				t.Errorf("prepare %v commit %v, want %v %v", leasePrepare.Load(), committed, tt.prepare, tt.commit)
			}
			if (events == 1) != (tt.commit && tt.commitErr == nil) {
				t.Errorf("%d events", events)
			}
		})
	}
}

func TestCoresWithoutLeases(t *testing.T) {
	answer := func(body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	ready := answer(`{"lease_store":{"ready":true}}`)
	copying := answer(`{"lease_store":{"ready":false}}`)
	old := answer(`{"lease_store":null}`)
	cfg := &config.Cluster{Peers: []string{ready, copying, old, "127.0.0.1:1"}}
	want := []string{"this core", copying, old, "127.0.0.1:1"}
	slices.Sort(want)
	if got := coresWithoutLeases(http.DefaultClient, cfg, false); !slices.Equal(got, want) {
		t.Errorf("waiting for %v, want %v", got, want)
	}
	if got := coresWithoutLeases(http.DefaultClient, &config.Cluster{Peers: []string{ready}}, true); len(got) != 0 {
		t.Errorf("every core is ready, got %v", got)
	}
}

func TestSwitchingOwnServersOffIsRemembered(t *testing.T) {
	on, off := true, false
	c := &config.Cluster{}
	for _, tt := range []struct {
		set  *bool
		keep bool
	}{{&off, false}, {&on, false}, {nil, false}, {&off, true}, {&off, true}, {nil, true}, {&on, false}} {
		configUpdate{OwnServers: tt.set}.applyTo(c)
		if c.KeepDnsmasq != tt.keep {
			t.Fatalf("after %v: keep_dnsmasq %v, want %v", tt.set, c.KeepDnsmasq, tt.keep)
		}
	}
}

func TestOwnServersNeedsEveryCoresLeases(t *testing.T) {
	t.Cleanup(func() { ownServersLeasesGuard = nil })
	on := &config.Cluster{OwnServers: true}
	ownServersLeasesGuard = func() []string { return []string{"core-2"} }
	if err := checkOwnServers(&config.Cluster{}, on); err == nil || !strings.Contains(err.Error(), "core-2") {
		t.Fatalf("leases not copied yet must block the switch: %v", err)
	}
	if err := checkOwnServers(on, on); err != nil {
		t.Fatalf("an unchanged setting is not checked again: %v", err)
	}
	ownServersLeasesGuard = func() []string { return nil }
	if err := checkOwnServers(&config.Cluster{}, on); err != nil {
		t.Fatalf("every core is ready: %v", err)
	}
}
