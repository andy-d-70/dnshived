// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

//go:build go1.25

package agent

import (
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/helper"
	"dnshived/internal/identity"
)

func TestOtherServerRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scopes := map[string]config.ScopeConfig{"office": {Parent: "eth0", VLANID: 2, VIP: "192.0.2.254/24"}}
		a := New(config.RoleCore2, "core-2", 1, "psk", "/tmp", scopes, nil)
		answers := make(chan bool, 1)
		var fail atomic.Bool
		heard := false
		a.lone.ask = func(items []helper.InterfaceItem) ([]bool, error) {
			select {
			case heard = <-answers:
			default:
			}
			if fail.Load() {
				return nil, errors.New("helper gone")
			}
			return []bool{heard}, nil
		}
		refusal := func() string { return a.otherServerRefusal("office", time.Now()) }
		a.lone.since = time.Now().Add(-loneTurn)

		if refusal() == "" {
			t.Fatal("nothing asked yet: must not serve")
		}
		synctest.Wait()
		if got := refusal(); got != "" {
			t.Fatalf("nothing answered, refused: %s", got)
		}
		answers <- true
		time.Sleep(loneCheckEvery)
		synctest.Wait()
		if refusal() == "" {
			t.Fatal("another server answers: must not serve")
		}
		answers <- false
		time.Sleep(a.silenceNeeded() - loneCheckEvery)
		synctest.Wait()
		if refusal() == "" {
			t.Fatal("silent too short for this role")
		}
		time.Sleep(2 * loneCheckEvery)
		synctest.Wait()
		if got := refusal(); got != "" {
			t.Fatalf("silent long enough, refused: %s", got)
		}
		fail.Store(true)
		time.Sleep(loneCheckFresh + loneCheckEvery)
		synctest.Wait()
		if got := refusal(); got != "" {
			t.Fatalf("a check that cannot run must not stop serving: %s", got)
		}
		time.Sleep(loneWantedFor + 2*loneCheckEvery) // the loop ends by itself
		synctest.Wait()
	})
}

func TestOtherServerRefusal_ServedScopeStaysUntilSomethingIsHeard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scopes := map[string]config.ScopeConfig{"office": {Parent: "eth0", VLANID: 2, VIP: "192.0.2.254/24"}}
		a := New(config.RoleCore1, "core-1", 1, "psk", "/tmp", scopes, nil)
		a.lone.ask = func(items []helper.InterfaceItem) ([]bool, error) { return []bool{true}, nil }
		a.relayAuthorized = map[string]bool{"office": true}
		if got := a.otherServerRefusal("office", time.Now()); got != "" {
			t.Fatalf("served scope dropped before anything was heard: %s", got)
		}
		synctest.Wait()
		if a.otherServerRefusal("office", time.Now()) == "" {
			t.Fatal("heard another server: must give up")
		}
		time.Sleep(loneWantedFor + 2*loneCheckEvery)
		synctest.Wait()
	})
}

func TestLoneCheckAsksOnThisCoresInterface(t *testing.T) {
	scopes := map[string]config.ScopeConfig{"office": {Parent: "eth0", VLANID: 2, VIP: "192.0.2.254/24"}}
	a := New(config.RoleCore3, "core-3", 1, "psk", "/tmp", scopes, nil)
	a.SetPlatform(&config.Platform{Workers: []string{"eth0"}, WorkerOverrides: map[string]map[string]string{config.RoleCore3: {"eth0": "eth9"}}})
	var parent string
	a.lone.ask = func(items []helper.InterfaceItem) ([]bool, error) {
		parent = items[0].Parent
		return []bool{false}, nil
	}
	a.lone.checked, a.lone.heard = map[string]time.Time{}, map[string]time.Time{}
	a.loneRound([]string{"office"})
	if parent != "eth9" {
		t.Fatalf("asked on %q, want this core's eth9", parent)
	}
}

func TestWithheldScopes(t *testing.T) {
	scopes := map[string]config.ScopeConfig{"office": {}, "guest": {}, "quiet": {}}
	tests := []struct {
		name      string
		reachable bool
		want      []string
	}{
		{"majority reachable: nothing is withheld", true, nil},
		{"cut off: only the heard scope this core does not serve", false, []string{"guest"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := cluster.NewObserver(identity.Identity{ClusterID: "c", NodeID: "n", Role: config.RoleCore1}, "192.0.2.1:9443", nil, "psk")
			setPeer(o, "192.0.2.2:9443", config.RoleCore2, tt.reachable)
			setPeer(o, "192.0.2.3:9443", config.RoleCore3, tt.reachable)
			a := New(config.RoleCore1, "n", 1, "psk", t.TempDir(), scopes, o)
			a.lone.ask = func(items []helper.InterfaceItem) ([]bool, error) { return make([]bool, len(items)), nil }
			now := time.Now()
			a.lone.wanted, a.lone.checked, a.lone.running = map[string]time.Time{}, map[string]time.Time{}, true
			a.lone.heard = map[string]time.Time{"office": now, "guest": now, "quiet": now.Add(-time.Hour)}
			a.serving["office"] = true

			got := slices.Sorted(maps.Keys(a.withheldScopes(scopes, now)))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("withheld %v, want %v", got, tt.want)
			}
			if a.addressWithheld("guest") != (len(tt.want) > 0) {
				t.Fatalf("addressWithheld(guest) = %v", a.addressWithheld("guest"))
			}
		})
	}
}
