// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"context"
	"sync/atomic"
	"time"

	"dnshived/internal/dhcpserver"
)

type dropReason int

const (
	dropGateClosed dropReason = iota
	dropRateLimited
	dropClientLimited
	dropPendingFull
	dropMalformed
	dropHopLimit
	dropTransactionKey
	dropUpstreamWrite
	dropBadSource
	dropGIAddr
	dropUnknownTransaction
	dropDownstreamWrite
	dropAccess
	dropCount
)

var dropNames = [dropCount]string{
	dropGateClosed:         "gate_closed",
	dropRateLimited:        "rate_limited",
	dropClientLimited:      "client_limited",
	dropPendingFull:        "pending_full",
	dropMalformed:          "malformed",
	dropHopLimit:           "hop_limit",
	dropTransactionKey:     "transaction_key",
	dropUpstreamWrite:      "upstream_write",
	dropBadSource:          "bad_source",
	dropGIAddr:             "giaddr_mismatch",
	dropUnknownTransaction: "unknown_transaction",
	dropDownstreamWrite:    "downstream_write",
	dropAccess:             "access_list",
}

// vlanStats are one client interface's counters, read by the gate socket's status.
type vlanStats struct {
	requestsSeen      atomic.Int64
	requestsForwarded atomic.Int64
	repliesSeen       atomic.Int64
	repliesForwarded  atomic.Int64
	clientTableFull   atomic.Int64
	drops             [dropCount]atomic.Int64
}

func (s *vlanStats) drop(r dropReason) {
	s.drops[r].Add(1)
}

// VLANSnapshot is one client interface's counters at a point in time. Drops has an entry for every reason, zeros included.
type VLANSnapshot struct {
	RequestsSeen      int64            `json:"requests_seen"`
	RequestsForwarded int64            `json:"requests_forwarded"`
	RepliesSeen       int64            `json:"replies_seen"`
	RepliesForwarded  int64            `json:"replies_forwarded"`
	ClientTableFull   int64            `json:"client_table_full"`
	Drops             map[string]int64 `json:"drops"`
	Watch             *WatchSnapshot   `json:"watch,omitempty"`
	Flood             *FloodSnapshot   `json:"flood,omitempty"`
	Shadow            *ShadowSnapshot  `json:"shadow,omitempty"`
	// Server is what the relay's own DHCP server did for this VLAN's scope, when it answers it.
	Server *dhcpserver.ScopeStats `json:"server,omitempty"`
}

func (s *vlanStats) snapshot() VLANSnapshot {
	snap := VLANSnapshot{
		RequestsSeen:      s.requestsSeen.Load(),
		RequestsForwarded: s.requestsForwarded.Load(),
		RepliesSeen:       s.repliesSeen.Load(),
		RepliesForwarded:  s.repliesForwarded.Load(),
		ClientTableFull:   s.clientTableFull.Load(),
		Drops:             make(map[string]int64, dropCount),
	}
	for i := range s.drops {
		snap.Drops[dropNames[i]] = s.drops[i].Load()
	}
	return snap
}

// statsWait bounds how long the status waits for the DHCP server.
const statsWait = 500 * time.Millisecond

// VLANSnapshots returns every client interface's counters, keyed by interface name.
func (r *Relay) VLANSnapshots() map[string]VLANSnapshot {
	var scopes map[string]dhcpserver.ScopeStats
	if ls := r.local.Load(); ls != nil {
		ctx, cancel := context.WithTimeout(context.Background(), statsWait)
		defer cancel()
		scopes, _ = ls.run.srv.ScopeStats(ctx) // a busy or stopped server leaves them out
	}
	r.cifMu.Lock()
	defer r.cifMu.Unlock()
	out := make(map[string]VLANSnapshot, len(r.clientIfaces))
	for _, ci := range r.clientIfaces {
		snap := ci.stats.snapshot()
		if ci.watch != nil {
			snap.Watch = ci.watch.snapshot()
			snap.Watch.Scope = ci.scope
		}
		if ci.flood != nil {
			snap.Flood = ci.flood.snapshot()
		}
		snap.Shadow = ci.shadow.snapshot()
		if st, ok := scopes[ci.scope]; ok {
			snap.Server = &st
		}
		out[ci.name] = snap
	}
	return out
}
