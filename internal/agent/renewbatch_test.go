// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"dnshived/internal/arbiter"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/identity"
)

type countingArbiter struct {
	mu    sync.Mutex
	calls map[string]int
	old   bool // a release without the batch route
	down  bool
}

func (c *countingArbiter) take() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.calls
	c.calls = map[string]int{}
	return out
}

func (c *countingArbiter) serve(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	arbiter.New([]byte("psk"), func() bool { return true }, t.TempDir()).AddRoutes(mux)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.calls[r.URL.Path]++
		old, down := c.old, c.down
		c.mu.Unlock()
		switch {
		case down:
			panic(http.ErrAbortHandler)
		case old && r.URL.Path == "/api/v1/token/renew-batch":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		default:
			mux.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

const (
	batchPath   = "/api/v1/token/renew-batch"
	renewPath   = "/api/v1/token/renew"
	requestPath = "/api/v1/token/request"
)

// batchSetup is an agent holding grants for n scopes from three real arbiters.
func batchSetup(t *testing.T, n int) (*Agent, []string, [3]*countingArbiter) {
	t.Helper()
	var arbs [3]*countingArbiter
	var addrs [3]string
	for i := range arbs {
		arbs[i] = &countingArbiter{calls: map[string]int{}}
		addrs[i] = arbs[i].serve(t).Listener.Addr().String()
	}
	scopes := make([]string, n)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("net-%d", i)
	}
	all := map[string]config.ScopeConfig{}
	for _, s := range scopes {
		all[s] = testScopes(s)[s]
	}
	o := cluster.NewObserver(identity.Identity{ClusterID: "c", NodeID: "node", Role: config.RoleCore1}, addrs[0], nil, "psk")
	setPeer(o, addrs[1], config.RoleCore2, true)
	setPeer(o, addrs[2], config.RoleCore3, true)
	a := New(config.RoleCore1, "node", 1, "psk", t.TempDir(), all, o)
	a.SetSelfAddr(addrs[0])
	// A new arbiter grants nothing for its first 15 s but takes back a still valid grant on renewal.
	for _, s := range scopes {
		a.tokenRaw[s] = map[string]json.RawMessage{}
		for _, addr := range addrs {
			tok := arbiter.Token{Scope: s, Owner: "node", Incarnation: 1, ExpiresAt: time.Now().Add(10 * time.Second), Nonce: s}
			tok.Signature = tok.Sign([]byte("psk"))
			a.tokenRaw[s][addr], _ = json.Marshal(tok)
		}
	}
	for _, c := range arbs {
		c.take()
	}
	return a, scopes, arbs
}

func renewRound(t *testing.T, a *Agent, scopes []string) {
	t.Helper()
	batch := a.startRenewBatch(scopes)
	for _, b := range batch {
		<-b.done
	}
	for _, s := range scopes {
		if !a.acquireWitnessWith(s, batch) {
			t.Fatalf("%s: not renewed", s)
		}
	}
}

func TestRenewBatch_OneRequestPerCore(t *testing.T) {
	a, scopes, arbs := batchSetup(t, 40)
	for round := range 3 {
		renewRound(t, a, scopes)
		for i, c := range arbs {
			got := c.take()
			if got[batchPath] != 1 || got[renewPath] != 0 || got[requestPath] != 0 {
				t.Fatalf("round %d, arbiter %d: %v, want one batch and nothing else", round, i, got)
			}
		}
	}
}

func TestRenewBatch_OlderCoreIsAskedSingly(t *testing.T) {
	a, scopes, arbs := batchSetup(t, 5)
	arbs[2].old = true
	renewRound(t, a, scopes)
	waitFor(t, func() bool {
		arbs[2].mu.Lock()
		defer arbs[2].mu.Unlock()
		return arbs[2].calls[renewPath] == 5
	})
	if got := arbs[2].take(); got[batchPath] != 1 || got[requestPath] != 0 {
		t.Fatalf("older core: %v", got)
	}
	renewRound(t, a, scopes)
	waitFor(t, func() bool {
		arbs[2].mu.Lock()
		defer arbs[2].mu.Unlock()
		return arbs[2].calls[renewPath] == 5
	})
	if got := arbs[2].take(); got[batchPath] != 0 {
		t.Fatalf("older core was sent a batch again: %v", got)
	}
}

func TestRenewBatch_UnreachableCoreIsAskedOnce(t *testing.T) {
	a, scopes, arbs := batchSetup(t, 20)
	arbs[2].down = true
	renewRound(t, a, scopes)
	got := arbs[2].take()
	if got[renewPath] != 0 || got[requestPath] != 0 {
		t.Fatalf("an unreachable core was asked again per scope: %v", got)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}
