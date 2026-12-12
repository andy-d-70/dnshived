// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"encoding/binary"
	"fmt"
	"time"

	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs"
)

const originDHCPServer uint8 = 1

// LeaseStore keeps leases and the lease history in a dnsstore log on local disk. Commit returns only after
// the batch is synced. Not safe for concurrent Commit calls from several goroutines without the store's own lock,
// which dnsstore provides.
type LeaseStore struct {
	st *dnsstore.Store
}

// OpenLeaseStore opens or creates the store in dir (owner-only permissions required).
func OpenLeaseStore(dir string, fsys vfs.FS, keys dnsstore.Keys) (*LeaseStore, error) {
	st, err := dnsstore.Open(dir, dnsstore.Options{FS: fsys, Keys: keys, Create: true})
	if err != nil {
		return nil, fmt.Errorf("open lease store %s: %w", dir, err)
	}
	return &LeaseStore{st: st}, nil
}

// Recovery says what opening the store had to repair.
func (s *LeaseStore) Recovery() dnsstore.RecoveryInfo { return s.st.Recovery() }

// Leases returns every lease row. A row that does not decode stops the load: the server must not
// hand out addresses from a lease table it cannot read completely.
func (s *LeaseStore) Leases() ([]Lease, error) {
	var out []Lease
	var bad error
	s.st.View().Range(rowLease, func(id dnsstore.ID, _ uint64, body []byte) bool {
		l, err := decodeLease(body)
		if err != nil {
			bad = fmt.Errorf("lease row %x: %w", id[:4], err)
			return false
		}
		out = append(out, l)
		return true
	})
	return out, bad
}

// History returns every history row.
func (s *LeaseStore) History() ([]Lease, error) {
	var out []Lease
	var bad error
	s.st.View().Range(rowHistory, func(id dnsstore.ID, _ uint64, body []byte) bool {
		l, err := decodeLease(body)
		if err != nil {
			bad = fmt.Errorf("history row %x: %w", id[:4], err)
			return false
		}
		out = append(out, l)
		return true
	})
	return out, bad
}

// Commit writes ops as one batch and returns the new revision after the sync.
func (s *LeaseStore) Commit(ops []dnsstore.Op, now time.Time) (uint64, error) {
	if len(ops) == 0 {
		return s.st.View().Rev(), nil
	}
	return s.st.Commit(dnsstore.Batch{Origin: originDHCPServer, Author: "dhcp-server", TimeMs: now.UnixMilli(), Ops: ops})
}

// Rev is the revision of the last committed batch.
func (s *LeaseStore) Rev() uint64 { return s.st.View().Rev() }

// Close closes the underlying store.
func (s *LeaseStore) Close() error { return s.st.Close() }

func putLease(l *Lease) dnsstore.Op {
	return dnsstore.Op{Kind: dnsstore.OpPut, Type: rowLease, ID: leaseRowID(l.Scope, l.IP), Body: l.encode()}
}

func putHistory(l *Lease) dnsstore.Op {
	return dnsstore.Op{Kind: dnsstore.OpPut, Type: rowHistory, ID: historyRowID(l), Body: l.encode()}
}

// OutboxOp is a local write the cluster has not confirmed yet: the row and the replicated revision it was
// based on.
type OutboxOp struct {
	Type uint8       `json:"type"`
	ID   dnsstore.ID `json:"id"`
	Body []byte      `json:"body"`
	Base uint64      `json:"base"`
}

func putMarker(typ uint8, id dnsstore.ID, base uint64) dnsstore.Op {
	return dnsstore.Op{Kind: dnsstore.OpPut, Type: rowOutbox, ID: id, Body: binary.AppendUvarint([]byte{typ}, base)}
}

func delMarker(id dnsstore.ID) dnsstore.Op {
	return dnsstore.Op{Kind: dnsstore.OpDel, Type: rowOutbox, ID: id}
}

// Outbox returns the unconfirmed writes. A marker whose row is missing or unreadable fails the load: the
// store is damaged and the server must not guess.
func (s *LeaseStore) Outbox() ([]OutboxOp, error) {
	v := s.st.View()
	var out []OutboxOp
	var bad error
	v.Range(rowOutbox, func(id dnsstore.ID, _ uint64, body []byte) bool {
		if len(body) < 2 || (body[0] != rowLease && body[0] != rowHistory) {
			bad = fmt.Errorf("outbox marker %x: %w", id[:4], ErrLeaseRow)
			return false
		}
		base, k := binary.Uvarint(body[1:])
		if k <= 0 || k != len(body)-1 {
			bad = fmt.Errorf("outbox marker %x: %w", id[:4], ErrLeaseRow)
			return false
		}
		row, _, ok := v.Get(body[0], id)
		if !ok {
			bad = fmt.Errorf("outbox marker %x has no row: %w", id[:4], ErrLeaseRow)
			return false
		}
		out = append(out, OutboxOp{Type: body[0], ID: id, Body: append([]byte(nil), row...), Base: base})
		return true
	})
	return out, bad
}

// rowBody is the current body of a row, if any.
func (s *LeaseStore) rowBody(typ uint8, id dnsstore.ID) ([]byte, bool) {
	b, _, ok := s.st.View().Get(typ, id)
	return b, ok
}
