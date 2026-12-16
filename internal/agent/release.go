// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/loglevel"
)

// dropBatchDelay collects the scopes closed together into one request per witness.
const dropBatchDelay = 20 * time.Millisecond

// lockGate serialises opening, renewing and closing one scope's gate; it returns the unlock.
func (a *Agent) lockGate(scope string) func() {
	v, _ := a.gateLocks.LoadOrStore(scope, new(sync.Mutex))
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// queueDrop remembers the grants held for scope, to give them back to the witnesses that issued them.
func (a *Agent) queueDrop(scope string) {
	a.tokenMu.RLock()
	held := make(map[string]json.RawMessage, len(a.tokenRaw[scope]))
	for addr, raw := range a.tokenRaw[scope] {
		held[addr] = raw
	}
	a.tokenMu.RUnlock()
	if len(held) == 0 {
		return
	}
	a.dropMu.Lock()
	defer a.dropMu.Unlock()
	if a.drops == nil {
		a.drops = make(map[string][]json.RawMessage)
		time.AfterFunc(dropBatchDelay, a.sendDrops)
	}
	for addr, raw := range held {
		a.drops[addr] = append(a.drops[addr], raw)
	}
}

// dropLeaseWait is how long a release may wait for this core's own leases to replicate.
const dropLeaseWait = 2 * time.Second

// SetLeasesSettled sets the wait for this core's unreplicated DHCP leases. Call before the agent runs.
func (a *Agent) SetLeasesSettled(fn func(context.Context) (uint64, bool)) { a.leasesSettled = fn }

type dropRequest struct {
	Tokens    []json.RawMessage `json:"tokens"`
	LeaseRev  uint64            `json:"lease_rev"`
	CheckOnly bool              `json:"check_only,omitempty"`
}

// sendDrops gives the queued grants back once every core that could take the scopes over has the leases handed out
// here. Whatever cannot be confirmed is not given back: those grants run out instead.
func (a *Agent) sendDrops() {
	a.dropMu.Lock()
	drops := a.drops
	a.drops = nil
	a.dropMu.Unlock()

	var rev uint64
	if a.leasesSettled != nil {
		ctx, cancel := context.WithTimeout(context.Background(), dropLeaseWait)
		var ok bool
		rev, ok = a.leasesSettled(ctx)
		cancel()
		if !ok {
			loglevel.Warnf("[AGENT:TOKEN_DROP] DHCP leases of this core did not replicate within %s, grants run out instead", dropLeaseWait)
			return
		}
	}

	var peers []arbiterCandidate
	fallback := make(map[string]string)
	for _, c := range a.arbiterAddrs() {
		fallback[c.addr] = c.fallback
		if c.addr != a.selfAddr {
			peers = append(peers, c)
		}
	}
	var all []json.RawMessage
	for _, tokens := range drops {
		all = append(all, tokens...)
	}
	// Asked before anything is released: a majority can form without any one witness.
	var notReady atomic.Bool
	var wg sync.WaitGroup
	for _, c := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !a.sendDrop(c.addr, c.fallback, dropRequest{Tokens: all, LeaseRev: rev, CheckOnly: true}) {
				notReady.Store(true)
			}
		}()
	}
	wg.Wait()
	if notReady.Load() {
		return
	}
	for addr, tokens := range drops {
		go a.sendDrop(addr, fallback[addr], dropRequest{Tokens: tokens, LeaseRev: rev})
	}
}

// sendDrop reports false when the witness may be up and did not agree; one that cannot be dialled cannot take a
// scope over either.
func (a *Agent) sendDrop(addr, fallback string, req dropRequest) bool {
	body, err := json.Marshal(req)
	if err != nil {
		loglevel.Warnf("[AGENT:TOKEN_DROP] %v", err)
		return false
	}
	resp, err := a.postDrop(addr, body)
	down := dialFailed(err)
	if err != nil && fallback != "" {
		resp, err = a.postDrop(fallback, body)
		down = down && dialFailed(err)
	}
	if err != nil {
		loglevel.Warnf("[AGENT:TOKEN_DROP] %s not reached: %v", addr, err)
		return down
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		loglevel.WarnOnChange("token-drop:"+addr, resp.Status, "[AGENT:TOKEN_DROP] %s does not take released grants (%s), they run out instead", addr, resp.Status)
		return false
	}
	return true
}

func dialFailed(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func (a *Agent) postDrop(addr string, body []byte) (*http.Response, error) {
	return a.witnessHTTPClient().Post(a.witnessScheme()+"://"+addr+"/api/v1/token/drop", "application/json", bytes.NewReader(body))
}
