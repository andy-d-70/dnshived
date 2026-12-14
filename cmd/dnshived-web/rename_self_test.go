// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"
	"time"
)

// A rename is recorded in the node list; the core's own entry must show it, not an older local copy.
func TestOwnNameComesFromTheNodeList(t *testing.T) {
	reset := func() {
		selfIdentityCache.mu.Lock()
		selfIdentityCache.key, selfIdentityCache.role, selfIdentityCache.ctrl = "", "", ""
		selfIdentityCache.at = time.Time{}
		selfIdentityCache.mu.Unlock()
	}
	cfg := &WebConfig{SelfDisplayName: "old", Nodes: []NodeConfig{{Name: "core-1", Addr: "192.0.2.1:9443", DisplayName: "new"}}}
	reset()
	t.Cleanup(reset)
	selfIdentityCache.mu.Lock()
	selfIdentityCache.key, selfIdentityCache.at = "9443|"+nodesSharedToken(cfg), time.Now()
	selfIdentityCache.role, selfIdentityCache.ctrl = "core-1", "192.0.2.1:9443"
	selfIdentityCache.mu.Unlock()
	nodes := nodesIncludingSelf(cfg)
	if len(nodes) != 1 || nodes[0].DisplayName != "new" {
		t.Fatalf("nodes %+v", nodes)
	}
}
