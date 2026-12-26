// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// With two connections per core a renewal round grew with scopes x round trip and outlasted the permissions.
func TestWitnessClient_RenewsSeveralScopesAtOnce(t *testing.T) {
	var inFlight, peak, conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		n := inFlight.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(30 * time.Millisecond)
		inFlight.Add(-1)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	c := newWitnessClient(false)
	round := func() {
		var wg sync.WaitGroup
		for range maxConcurrentGateOps {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := c.Get(srv.URL)
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
			}()
		}
		wg.Wait()
	}
	round()
	if peak.Load() != witnessConnsPerCore || witnessConnsPerCore < 8 {
		t.Fatalf("%d requests in flight at once, want %d", peak.Load(), witnessConnsPerCore)
	}
	opened := conns.Load()
	round()
	if conns.Load() != opened {
		t.Errorf("%d new connections in the second round: they must be kept open", conns.Load()-opened)
	}
}

// A scope closed since the round began must not cost it three requests and a refused authorization.
func TestRenewScope_SkipsWhatIsNoLongerServed(t *testing.T) {
	path, fake := startFakeRelayGate(t)
	a := newRelayGateAgent(t, path)
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	a.SetSelfAddr(srv.Listener.Addr().String())

	a.renewScope("office", false, nil)
	if asked.Load() != 0 || len(fake.seen()) != 0 {
		t.Fatalf("a scope that is not served was renewed: %d requests, relay saw %v", asked.Load(), fake.seen())
	}
	a.mu.Lock()
	a.serving["office"] = true
	a.mu.Unlock()
	a.renewScope("office", false, nil)
	if asked.Load() == 0 {
		t.Fatal("a served scope was not renewed")
	}
}
