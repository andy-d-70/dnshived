// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"time"

	"dnshived/internal/arbiter"
	"dnshived/internal/loglevel"
)

// batchRetryAfter is how long a core that refused a batch, as one of an older release does, is asked singly.
const batchRetryAfter = 5 * time.Minute

// maxBatchReply bounds a batch answer (about 500 bytes per scope).
const maxBatchReply = 8 << 20

type batchGrant struct {
	raw       json.RawMessage
	expiresAt int64
}

// arbiterBatch is one core's answer to a round's renewals. Its fields are read only after done is closed.
type arbiterBatch struct {
	done        chan struct{}
	grants      map[string]batchGrant
	unreachable bool
}

// renewBatch holds a round's requests by arbiter address.
type renewBatch map[string]*arbiterBatch

type heldGrant struct {
	scope string
	raw   json.RawMessage
}

// stillServed drops the scopes closed since the round's list was made.
func (a *Agent) stillServed(scopes []string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool {
		return !a.closePending[s] && (!a.serving[s] || a.lastAppliedGate[s] == "closed")
	})
}

// startRenewBatch sends each core one request renewing every grant held from it. It does not wait: a slow core must
// not delay the others.
func (a *Agent) startRenewBatch(scopes []string) renewBatch {
	out := renewBatch{}
	now := time.Now()
	for _, c := range a.arbiterAddrs() {
		if now.Before(a.noBatchUntil(c.addr)) {
			continue
		}
		var held []heldGrant
		a.tokenMu.RLock()
		for _, s := range scopes {
			if raw, ok := a.tokenRaw[s][c.addr]; ok {
				held = append(held, heldGrant{s, raw})
			}
		}
		a.tokenMu.RUnlock()
		if len(held) == 0 {
			continue
		}
		// Last: skip hands the one retry of a silent instance to its caller, which then has to dial.
		if a.silent.skip(c.addr, now) {
			continue
		}
		b := &arbiterBatch{done: make(chan struct{}), grants: map[string]batchGrant{}}
		out[c.addr] = b
		go a.renewAll(c, held, b)
	}
	return out
}

func (a *Agent) renewAll(c arbiterCandidate, held []heldGrant, b *arbiterBatch) {
	defer close(b.done)
	for chunk := range slices.Chunk(held, arbiter.MaxRenewBatch) {
		items := make([]map[string]any, len(chunk))
		now := time.Now().Unix()
		for i, h := range chunk {
			items[i] = map[string]any{"token": h.raw, "nonce": randomHex(16), "timestamp": now}
		}
		body, err := json.Marshal(map[string]any{"items": items})
		if err != nil {
			loglevel.Warnf("[AGENT:RENEW_BATCH] encode: %v", err)
			return
		}
		resp, err := a.postBatch(c.addr, body)
		if err != nil && c.fallback != "" {
			resp, err = a.postBatch(c.fallback, body)
		}
		if err != nil {
			a.silent.failed(c.addr, time.Now())
			loglevel.Warnf("[AGENT:TOKEN_DENY] renewing %d scope(s) with %s failed: %v", len(chunk), c.addr, err)
			b.unreachable = true
			return
		}
		a.silent.answered(c.addr)
		if !a.readBatch(c.addr, resp, chunk, b) {
			return
		}
	}
}

func (a *Agent) postBatch(addr string, body []byte) (*http.Response, error) {
	return a.witnessHTTPClient().Post(a.witnessScheme()+"://"+addr+"/api/v1/token/renew-batch", "application/json", bytes.NewReader(body))
}

// readBatch takes the grants of one answer; false ends the batch, leaving its scopes to be asked singly.
func (a *Agent) readBatch(addr string, resp *http.Response, held []heldGrant, b *arbiterBatch) bool {
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusUnauthorized, http.StatusMethodNotAllowed:
		a.setNoBatch(addr, time.Now().Add(batchRetryAfter))
		return false
	default:
		return false
	}
	var reply struct {
		Results []struct {
			Accepted bool            `json:"accepted"`
			Token    json.RawMessage `json:"token"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBatchReply)).Decode(&reply); err != nil || len(reply.Results) != len(held) {
		loglevel.Warnf("[AGENT:TOKEN_DENY] unreadable renewal answer from %s: %d result(s) for %d scope(s): %v", addr, len(reply.Results), len(held), err)
		return false
	}
	for i, r := range reply.Results {
		if !r.Accepted {
			continue
		}
		expiresAt, err := a.checkGrant(held[i].scope, r.Token)
		if err != nil {
			loglevel.Warnf("[AGENT:TOKEN_DENY] grant from %s for scope %s rejected: %v", addr, held[i].scope, err)
			continue
		}
		b.grants[held[i].scope] = batchGrant{r.Token, expiresAt}
	}
	return true
}

// askBatched is askInstance, taking the answer from the round's batch where it has one.
func (a *Agent) askBatched(scope string, c arbiterCandidate, batch renewBatch) (json.RawMessage, int64, bool, bool) {
	if b := batch[c.addr]; b != nil {
		<-b.done
		if g, ok := b.grants[scope]; ok {
			return g.raw, g.expiresAt, true, false
		}
		if b.unreachable {
			return nil, 0, false, true
		}
	}
	return a.askInstance(scope, c)
}

func (a *Agent) noBatchUntil(addr string) time.Time {
	a.tokenMu.RLock()
	defer a.tokenMu.RUnlock()
	return a.noBatch[addr]
}

func (a *Agent) setNoBatch(addr string, until time.Time) {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	if a.noBatch == nil {
		a.noBatch = map[string]time.Time{}
	}
	a.noBatch[addr] = until
}
