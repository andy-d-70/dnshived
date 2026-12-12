// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sync"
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

// sendDrops gives the queued grants back. A witness that cannot be told, or runs an older version, lets them run out.
func (a *Agent) sendDrops() {
	a.dropMu.Lock()
	drops := a.drops
	a.drops = nil
	a.dropMu.Unlock()
	fallback := make(map[string]string)
	for _, c := range a.arbiterAddrs() {
		fallback[c.addr] = c.fallback
	}
	for addr, tokens := range drops {
		go func() {
			body, err := json.Marshal(map[string]any{"tokens": tokens})
			if err != nil {
				loglevel.Warnf("[AGENT:TOKEN_DROP] %v", err)
				return
			}
			resp, err := a.postDrop(addr, body)
			if err != nil && fallback[addr] != "" {
				resp, err = a.postDrop(fallback[addr], body)
			}
			if err != nil {
				loglevel.Warnf("[AGENT:TOKEN_DROP] %d grant(s) not released on %s, they run out instead: %v", len(tokens), addr, err)
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			if resp.StatusCode != http.StatusOK {
				loglevel.InfoOnChange("token-drop:"+addr, resp.Status, "[AGENT:TOKEN_DROP] %s does not take released grants (%s), they run out instead", addr, resp.Status)
			}
		}()
	}
}

func (a *Agent) postDrop(addr string, body []byte) (*http.Response, error) {
	return a.witnessHTTPClient().Post(a.witnessScheme()+"://"+addr+"/api/v1/token/drop", "application/json", bytes.NewReader(body))
}
