// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"dnshived/internal/dnsstore"
)

// Row types in the lease stores (the relay's local store and the cluster's replicated one).
const (
	rowLease    uint8 = 1
	rowHistory  uint8 = 2
	rowConflict uint8 = 3
	rowOutbox   uint8 = 4

	RowLease    = rowLease
	RowHistory  = rowHistory
	RowConflict = rowConflict
)

// LeaseState is the state of a lease row.
type LeaseState uint8

const (
	StateActive   LeaseState = 1
	StateReleased LeaseState = 2
	StateDeclined LeaseState = 3
)

// EndReason says why a lease moved to the history.
type EndReason uint8

const (
	EndReused EndReason = 1
)

const (
	tagScope     = 1
	tagIP        = 2
	tagClientKey = 3
	tagHWAddr    = 4
	tagHostname  = 5
	tagStart     = 6
	tagExpiry    = 7
	tagState     = 8
	tagLeaseSecs = 9
	tagEnded     = 10
	tagEndReason = 11

	maxClientKey = 256
	maxHostname  = 63
)

var ErrLeaseRow = errors.New("dhcp: malformed lease row")

// Lease is one address held (or last held) by one client. Times are Unix milliseconds.
type Lease struct {
	Scope     string
	IP        [4]byte
	ClientKey string
	HWAddr    []byte
	Hostname  string
	Start     int64
	Expiry    int64
	State     LeaseState
	LeaseSecs uint32
	Ended     int64
	EndReason EndReason
}

func leaseRowID(scope string, ip [4]byte) dnsstore.ID {
	h := sha256.New()
	h.Write([]byte("dhcp-lease\x00"))
	h.Write([]byte(scope))
	h.Write([]byte{0})
	h.Write(ip[:])
	return dnsstore.ID(h.Sum(nil)[:16])
}

// LeaseRowID is the id of the lease row of one scope address.
func LeaseRowID(scope string, ip [4]byte) dnsstore.ID { return leaseRowID(scope, ip) }

// HistoryRowID is the id of the history row of one ended lease.
func HistoryRowID(l *Lease) dnsstore.ID { return historyRowID(l) }

// DecodeLease reads a lease or history row body.
func DecodeLease(b []byte) (Lease, error) { return decodeLease(b) }

// Encode is the row body of l.
func (l *Lease) Encode() []byte { return l.encode() }

// Held reports whether l is an active lease that has not expired at ms (Unix milliseconds).
func (l *Lease) Held(ms int64) bool { return held(l, ms) }

// The history of one address keeps the last lease that ended on each of the last historyDays days, in rows that are
// written again when their day comes round, so it cannot grow without limit.
const (
	historyDays = 30
	dayMs       = 24 * 60 * 60 * 1000
)

func historyRowID(l *Lease) dnsstore.ID {
	h := sha256.New()
	h.Write([]byte("dhcp-history\x00"))
	h.Write([]byte(l.Scope))
	h.Write([]byte{0})
	h.Write(l.IP[:])
	var t [8]byte
	binary.LittleEndian.PutUint64(t[:], uint64(l.Ended/dayMs%historyDays))
	h.Write(t[:])
	return dnsstore.ID(h.Sum(nil)[:16])
}

func (l *Lease) encode() []byte {
	b := make([]byte, 0, 64+len(l.Scope)+len(l.ClientKey)+len(l.HWAddr)+len(l.Hostname))
	b = appendField(b, tagScope, []byte(l.Scope))
	b = appendField(b, tagIP, l.IP[:])
	b = appendField(b, tagClientKey, []byte(l.ClientKey))
	b = appendField(b, tagHWAddr, l.HWAddr)
	b = appendField(b, tagHostname, []byte(l.Hostname))
	b = appendUint(b, tagStart, uint64(l.Start))
	b = appendUint(b, tagExpiry, uint64(l.Expiry))
	b = appendUint(b, tagState, uint64(l.State))
	b = appendUint(b, tagLeaseSecs, uint64(l.LeaseSecs))
	b = appendUint(b, tagEnded, uint64(l.Ended))
	b = appendUint(b, tagEndReason, uint64(l.EndReason))
	return b
}

func appendField(b []byte, tag uint8, v []byte) []byte {
	if len(v) == 0 {
		return b
	}
	b = append(b, tag)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

func appendUint(b []byte, tag uint8, v uint64) []byte {
	if v == 0 {
		return b
	}
	return appendField(b, tag, binary.AppendUvarint(nil, v))
}

// decodeLease reads a row body; unknown tags are skipped so newer writers can add fields.
func decodeLease(b []byte) (Lease, error) {
	var l Lease
	var haveIP bool
	for len(b) > 0 {
		tag := b[0]
		n, k := binary.Uvarint(b[1:])
		if k <= 0 || n > uint64(len(b)-1-k) {
			return Lease{}, fmt.Errorf("%w: field %d length", ErrLeaseRow, tag)
		}
		v := b[1+k : 1+k+int(n)]
		b = b[1+k+int(n):]
		var err error
		switch tag {
		case tagScope:
			if len(v) > maxNameLen {
				return Lease{}, fmt.Errorf("%w: scope name", ErrLeaseRow)
			}
			l.Scope = string(v)
		case tagIP:
			if len(v) != 4 {
				return Lease{}, fmt.Errorf("%w: address", ErrLeaseRow)
			}
			l.IP, haveIP = [4]byte(v), true
		case tagClientKey:
			if len(v) > maxClientKey {
				return Lease{}, fmt.Errorf("%w: client key", ErrLeaseRow)
			}
			l.ClientKey = string(v)
		case tagHWAddr:
			if len(v) > 16 {
				return Lease{}, fmt.Errorf("%w: hardware address", ErrLeaseRow)
			}
			l.HWAddr = append([]byte(nil), v...)
		case tagHostname:
			if len(v) > maxHostname {
				return Lease{}, fmt.Errorf("%w: host name", ErrLeaseRow)
			}
			l.Hostname = string(v)
		case tagStart:
			l.Start, err = fieldInt(v)
		case tagExpiry:
			l.Expiry, err = fieldInt(v)
		case tagState:
			var s int64
			s, err = fieldInt(v)
			l.State = LeaseState(s)
		case tagLeaseSecs:
			var s int64
			s, err = fieldInt(v)
			if s > int64(^uint32(0)) {
				err = fmt.Errorf("%w: lease seconds", ErrLeaseRow)
			}
			l.LeaseSecs = uint32(s)
		case tagEnded:
			l.Ended, err = fieldInt(v)
		case tagEndReason:
			var s int64
			s, err = fieldInt(v)
			l.EndReason = EndReason(s)
		}
		if err != nil {
			return Lease{}, err
		}
	}
	if l.Scope == "" || !haveIP || l.State < StateActive || l.State > StateDeclined {
		return Lease{}, fmt.Errorf("%w: scope, address or state missing", ErrLeaseRow)
	}
	return l, nil
}

func fieldInt(v []byte) (int64, error) {
	n, k := binary.Uvarint(v)
	if k != len(v) || n > 1<<62 {
		return 0, fmt.Errorf("%w: number", ErrLeaseRow)
	}
	return int64(n), nil
}
