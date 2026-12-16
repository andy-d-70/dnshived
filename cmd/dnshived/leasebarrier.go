// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"sync"

	"dnshived/internal/dhcprelay"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

// leaseRounds follows the sync rounds with the local relay, so a scope handover can wait for the leases.
type leaseRounds struct {
	mu      sync.Mutex
	started uint64
	last    leaseRound
	acked   uint64
	changed chan struct{}
}

type leaseRound struct {
	seq    uint64
	active bool
	have   uint64
	outbox []dnsstore.ID
}

func (r *leaseRounds) begin() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started++
	return r.started
}

func (r *leaseRounds) finish(seq uint64, resp dhcprelay.LeaseSyncReply) {
	round := leaseRound{seq: seq, active: resp.Active, have: resp.Out.Have}
	if n := len(resp.Out.Outbox); n > 0 {
		round.outbox = make([]dnsstore.ID, n)
		for i, op := range resp.Out.Outbox {
			round.outbox[i] = op.ID
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = round
	if r.changed != nil {
		close(r.changed)
		r.changed = nil
	}
}

func (r *leaseRounds) noteAcked(rev uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.acked = max(r.acked, rev)
}

func (r *leaseRounds) view() (last leaseRound, started, acked uint64, changed <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.changed == nil {
		r.changed = make(chan struct{})
	}
	return r.last, r.started, r.acked, r.changed
}

// settled waits until every write the relay had unconfirmed in the first round begun after the call is decided by
// the cluster, and returns a revision that includes them.
func (r *leaseRounds) settled(ctx context.Context, poke func(), committed func() uint64) (uint64, bool) {
	_, after, _, _ := r.view()
	poke()
	var waiting map[dnsstore.ID]bool
	for {
		last, _, acked, changed := r.view()
		if last.seq > after {
			after = last.seq
			switch {
			case !last.active:
				return 0, true
			case waiting == nil:
				// A full round may have left writes out; wait for one that shows them all.
				if len(last.outbox) < dhcpserver.MaxOutboxPerRound {
					waiting = make(map[dnsstore.ID]bool, len(last.outbox))
					for _, id := range last.outbox {
						waiting[id] = true
					}
				}
			default:
				still := make(map[dnsstore.ID]bool, len(waiting))
				for _, id := range last.outbox {
					if waiting[id] {
						still[id] = true
					}
				}
				if len(last.outbox) < dhcpserver.MaxOutboxPerRound {
					waiting = still
				}
			}
			if waiting != nil && len(waiting) == 0 {
				return max(acked, committed()), true
			}
		}
		select {
		case <-ctx.Done():
			return 0, false
		case <-changed:
		}
	}
}

// applied waits until the relay holds the cluster's leases up to rev, or answers no scope itself.
func (r *leaseRounds) applied(ctx context.Context, rev uint64, poke func()) bool {
	_, after, _, _ := r.view()
	poke()
	for {
		last, _, _, changed := r.view()
		if last.seq > 0 && last.active && last.have >= rev || last.seq > after && !last.active {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-changed:
		}
	}
}

func leasesSettled(ctx context.Context) (uint64, bool) {
	l := leaseStore.Load()
	if l == nil {
		return 0, true
	}
	return l.rounds.settled(ctx, l.poke, l.store.CommitIndex)
}

func leasesApplied(ctx context.Context, rev uint64) bool {
	l := leaseStore.Load()
	if l == nil || rev == 0 {
		return true
	}
	return l.rounds.applied(ctx, rev, l.poke)
}
