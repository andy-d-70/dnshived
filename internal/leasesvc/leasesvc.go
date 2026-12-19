// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package leasesvc is the cluster side of DHCP lease replication: the write gate that decides each lease
// write against the replicated store, and the reading of rows changed since a revision.
package leasesvc

import (
	"crypto/sha256"
	"slices"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

// Outcome is the gate's decision for one batch of writes: the store operations to commit and, per write, whether
// it was accepted or refused. A refused write is kept as a conflict row (first wins, the later one is kept).
type Outcome struct {
	Ops       []dnsstore.Op
	Accepted  []dnsstore.ID
	Conflicts []dnsstore.ID
}

// Gate decides writes against the committed view v at time nowMs. A lease write is accepted when it is based on
// the current revision of its row, when the row belongs to the same client, or when the row's lease is no longer
// held; otherwise it would overwrite another client's active lease and is refused. History rows are accepted.
// Writes that do not decode or whose id does not match their content are refused. Must run serialised with the
// commit of its result.
func Gate(v *dnsstore.View, writes []dhcpserver.OutboxOp, nowMs int64) Outcome {
	var out Outcome
	type cur struct {
		body []byte
		rev  uint64
		ok   bool
	}
	staged := map[dnsstore.ID]cur{}
	current := func(id dnsstore.ID) cur {
		if c, ok := staged[id]; ok {
			return c
		}
		b, rev, ok := v.Get(dhcpserver.RowLease, id)
		return cur{body: b, rev: rev, ok: ok}
	}
	for _, w := range writes {
		l, err := dhcpserver.DecodeLease(w.Body)
		if err != nil {
			out.Conflicts = append(out.Conflicts, w.ID)
			continue
		}
		switch w.Type {
		case dhcpserver.RowHistory:
			if dhcpserver.HistoryRowID(&l) != w.ID {
				out.Conflicts = append(out.Conflicts, w.ID)
				continue
			}
			old, _, ok := v.Get(dhcpserver.RowHistory, w.ID)
			if was, err := dhcpserver.DecodeLease(old); !ok || err != nil || l.Ended > was.Ended {
				out.Ops = append(out.Ops, put(dhcpserver.RowHistory, w.ID, w.Body))
			}
			out.Accepted = append(out.Accepted, w.ID)
		case dhcpserver.RowLease:
			if dhcpserver.LeaseRowID(l.Scope, l.IP) != w.ID {
				out.Conflicts = append(out.Conflicts, w.ID)
				continue
			}
			c := current(w.ID)
			if !c.ok || c.rev == w.Base || allows(c.body, l, nowMs) {
				if !c.ok || !slices.Equal(c.body, w.Body) {
					out.Ops = append(out.Ops, put(dhcpserver.RowLease, w.ID, w.Body))
				}
				staged[w.ID] = cur{body: w.Body, rev: unseenRev, ok: true}
				out.Accepted = append(out.Accepted, w.ID)
				continue
			}
			out.Ops = append(out.Ops, put(dhcpserver.RowConflict, conflictID(w.ID, w.Body), w.Body))
			out.Conflicts = append(out.Conflicts, w.ID)
		case dhcpserver.RowConflict:
			// Only the row of a restored backup: a kept entry is added, never replaced.
			if conflictID(dhcpserver.LeaseRowID(l.Scope, l.IP), w.Body) != w.ID {
				out.Conflicts = append(out.Conflicts, w.ID)
				continue
			}
			if _, _, ok := v.Get(dhcpserver.RowConflict, w.ID); !ok {
				out.Ops = append(out.Ops, put(dhcpserver.RowConflict, w.ID, w.Body))
			}
			out.Accepted = append(out.Accepted, w.ID)
		default:
			out.Conflicts = append(out.Conflicts, w.ID)
		}
	}
	return out
}

// allows reports whether a write of l may replace the row body cur: same client, or cur no longer held.
func allows(cur []byte, l dhcpserver.Lease, nowMs int64) bool {
	c, err := dhcpserver.DecodeLease(cur)
	if err != nil {
		return false
	}
	return c.ClientKey == l.ClientKey || !c.Held(nowMs)
}

// unseenRev marks a row written earlier in the same batch: no writer can have based a write on it.
const unseenRev = ^uint64(0)

func put(typ uint8, id dnsstore.ID, body []byte) dnsstore.Op {
	return dnsstore.Op{Kind: dnsstore.OpPut, Type: typ, ID: id, Body: append([]byte(nil), body...)}
}

func conflictID(id dnsstore.ID, body []byte) dnsstore.ID {
	h := sha256.New()
	h.Write([]byte("dhcp-conflict\x00"))
	h.Write(id[:])
	h.Write(body)
	return dnsstore.ID(h.Sum(nil)[:16])
}

// Since returns lease rows committed after revision after, oldest first, at most limit of them, and the
// revision the caller holds once it has applied them.
func Since(v *dnsstore.View, after uint64, limit int) ([]dhcpserver.RemoteRow, uint64) {
	if after >= v.Rev() {
		return nil, after
	}
	var rows []dhcpserver.RemoteRow
	v.Range(dhcpserver.RowLease, func(id dnsstore.ID, rev uint64, body []byte) bool {
		if rev > after {
			rows = append(rows, dhcpserver.RemoteRow{ID: id, Rev: rev, Body: append([]byte(nil), body...)})
		}
		return true
	})
	slices.SortFunc(rows, func(a, b dhcpserver.RemoteRow) int {
		switch {
		case a.Rev < b.Rev:
			return -1
		case a.Rev > b.Rev:
			return 1
		}
		return 0
	})
	if limit > 0 && len(rows) > limit {
		last := rows[limit-1].Rev
		cut := limit
		for cut < len(rows) && rows[cut].Rev == last {
			cut++
		}
		return rows[:cut], last
	}
	return rows, max(v.Rev(), after)
}
