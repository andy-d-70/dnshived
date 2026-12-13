// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"

	"dnshived/internal/activation"
	"dnshived/internal/config"
)

func TestCheckOwnServers(t *testing.T) {
	old := ownServersGuard
	t.Cleanup(func() { ownServersGuard = old })
	active := true
	ownServersGuard = func() activation.Result {
		return activation.Result{Required: activation.OwnServersVersion, Active: active, Blocking: []activation.Blocker{{Name: "core-2", Reason: "older"}}}
	}
	on := &config.Cluster{OwnServers: true}
	if err := checkOwnServers(&config.Cluster{}, on); err != nil {
		t.Fatalf("nothing stands in the way: %v", err)
	}
	active = false
	if err := checkOwnServers(&config.Cluster{}, on); err == nil || !strings.Contains(err.Error(), "core-2") {
		t.Fatalf("an old core must block the switch: %v", err)
	}
	broken := &config.Cluster{OwnServers: true, Scopes: map[string]config.ScopeConfig{"new": {VLANID: 9}}}
	if err := checkOwnServers(on, broken); err == nil || !strings.Contains(err.Error(), "new") {
		t.Fatalf("while on, a scope the own server cannot answer must be refused: %v", err)
	}
	if err := checkOwnServers(on, on); err != nil {
		t.Fatalf("an unchanged setting is not checked again: %v", err)
	}
	if err := checkOwnServers(on, &config.Cluster{}); err != nil {
		t.Fatalf("switching back is never refused: %v", err)
	}
	active = true
	bad := &config.Cluster{OwnServers: true, ScopeDefaults: &config.ScopeDefaults{Upstream: []string{"resolver.example"}}}
	if err := checkOwnServers(&config.Cluster{}, bad); err == nil {
		t.Fatal("a server the relay cannot use must block the switch")
	}
}
