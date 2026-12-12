// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDNSCore answers the DNS store status and commit routes; leader reports whether it leads right now.
func fakeDNSCore(t *testing.T, name string, leader func() bool, commitCode int) (NodeConfig, *atomic.Int32) {
	t.Helper()
	var writes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		role := "follower"
		if leader() {
			role = "leader"
		}
		switch r.URL.Path {
		case "/api/v1/dnsstore/status":
			_, _ = w.Write([]byte(`{"rev":1,"replication":{"role":"` + role + `"}}`))
		case "/api/v1/dnsstore/settings":
			writes.Add(1)
			if role != "leader" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"not_leader"}`))
				return
			}
			w.WriteHeader(commitCode)
			if commitCode == http.StatusOK {
				_, _ = w.Write([]byte(`{"ok":true}`))
			} else {
				_, _ = w.Write([]byte(`{"error":"refused"}`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return NodeConfig{Name: name, Addr: strings.TrimPrefix(srv.URL, "http://")}, &writes
}

func withLeaderTiming(t *testing.T, wait, step time.Duration) {
	t.Helper()
	ow, os := dsLeaderWait, dsLeaderStep
	dsLeaderWait, dsLeaderStep = wait, step
	t.Cleanup(func() { dsLeaderWait, dsLeaderStep = ow, os })
}

func TestDSWrite_WaitsForANewLeader(t *testing.T) {
	withLeaderTiming(t, 2*time.Second, 20*time.Millisecond)
	start := time.Now()
	elected := func() bool { return time.Since(start) > 150*time.Millisecond }
	a, _ := fakeDNSCore(t, "core-1", elected, http.StatusOK)
	b, _ := fakeDNSCore(t, "core-2", func() bool { return false }, http.StatusOK)
	out, errText := dsWrite(&WebConfig{Nodes: []NodeConfig{a, b}}, "/api/v1/dnsstore/settings", map[string]any{"authoritative": true})
	if errText != "" || out == nil {
		t.Fatalf("a write during an election must reach the new leader, got %q", errText)
	}
}

func TestDSWrite_GivesUpWithoutLeaderAndSaysWhy(t *testing.T) {
	withLeaderTiming(t, 100*time.Millisecond, 20*time.Millisecond)
	a, _ := fakeDNSCore(t, "core-1", func() bool { return false }, http.StatusOK)
	_, errText := dsWrite(&WebConfig{Nodes: []NodeConfig{a}}, "/api/v1/dnsstore/settings", map[string]any{"authoritative": true})
	if !strings.Contains(errText, "no core accepted the write as leader") || !strings.Contains(errText, "no leader for") {
		t.Fatalf("got %q", errText)
	}
}

func TestDSWrite_ARefusalIsNotRetried(t *testing.T) {
	withLeaderTiming(t, 2*time.Second, 20*time.Millisecond)
	a, writes := fakeDNSCore(t, "core-1", func() bool { return true }, http.StatusBadRequest)
	_, errText := dsWrite(&WebConfig{Nodes: []NodeConfig{a}}, "/api/v1/dnsstore/settings", map[string]any{"authoritative": true})
	if errText != "refused" || writes.Load() != 1 {
		t.Fatalf("a refusal is final: %q after %d writes", errText, writes.Load())
	}
}
