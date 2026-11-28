// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs/faultfs"
)

const storeDir = "/data/leases"

var testKeys = dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: []byte("dhcp-server-test-key-0123456789ab")}}

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func lease(last byte, client string, state LeaseState) Lease {
	return Lease{Scope: "office", IP: [4]byte{10, 0, 10, last}, ClientKey: client, State: state,
		Start: t0.UnixMilli(), Expiry: t0.Add(time.Hour).UnixMilli(), LeaseSecs: 3600}
}

// scenario is three batches; state[k] is the expected lease table after k acknowledged batches.
func scenario() (batches [][]dnsstore.Op, state []map[[4]byte]string) {
	a := lease(100, "A", StateActive)
	b := lease(101, "B", StateActive)
	aRel := a
	aRel.State = StateReleased
	c := lease(100, "C", StateActive)
	hist := aRel
	hist.Ended, hist.EndReason = t0.Add(time.Minute).UnixMilli(), EndReused
	batches = [][]dnsstore.Op{
		{putLease(&a)},
		{putLease(&b), putLease(&aRel)},
		{putHistory(&hist), putLease(&c)},
	}
	state = []map[[4]byte]string{
		{},
		{a.IP: "A/1"},
		{a.IP: "A/2", b.IP: "B/1"},
		{a.IP: "C/1", b.IP: "B/1"},
	}
	return batches, state
}

func snapshot(t *testing.T, s *LeaseStore) map[[4]byte]string {
	t.Helper()
	ls, err := s.Leases()
	if err != nil {
		t.Fatal(err)
	}
	out := map[[4]byte]string{}
	for _, l := range ls {
		out[l.IP] = fmt.Sprintf("%s/%d", l.ClientKey, l.State)
	}
	return out
}

func equalState(a, b map[[4]byte]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestLeaseStore_CommitAndReopen(t *testing.T) {
	fs := faultfs.New(1)
	s, err := OpenLeaseStore(storeDir, fs, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	batches, state := scenario()
	for _, b := range batches {
		if _, err := s.Commit(b, t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLeaseStore(storeDir, fs, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := snapshot(t, s); !equalState(got, state[3]) {
		t.Fatalf("after reopen %v, want %v", got, state[3])
	}
	hist, err := s.History()
	if err != nil || len(hist) != 1 || hist[0].ClientKey != "A" {
		t.Fatalf("history %+v, %v", hist, err)
	}
	if rev := s.Rev(); rev == 0 {
		t.Fatal("revision not advanced")
	}
	if _, err := s.Commit(nil, t0); err != nil {
		t.Fatal("an empty commit is a no-op")
	}
}

func TestLeaseStore_UnreadableRowRefusesLoad(t *testing.T) {
	fs := faultfs.New(2)
	s, err := OpenLeaseStore(storeDir, fs, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	bad := dnsstore.Op{Kind: dnsstore.OpPut, Type: rowLease, ID: dnsstore.ID{9}, Body: []byte{tagScope, 40}}
	if _, err := s.Commit([]dnsstore.Op{bad}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Leases(); !errors.Is(err, ErrLeaseRow) {
		t.Fatalf("err = %v, want ErrLeaseRow: a table that is not completely readable must not be served", err)
	}
}

// TestLeaseStore_CrashAtEveryIOPoint: after a crash at any write, every acknowledged batch is present
// and the last one is either fully present or fully absent.
func TestLeaseStore_CrashAtEveryIOPoint(t *testing.T) {
	batches, state := scenario()
	clean := faultfs.New(0)
	s, err := OpenLeaseStore(storeDir, clean, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range batches {
		if _, err := s.Commit(b, t0); err != nil {
			t.Fatal(err)
		}
	}
	total := clean.Ops()
	for n := 1; n <= total; n++ {
		for _, torn := range []bool{false, true} {
			t.Run(fmt.Sprintf("op%d_torn%v", n, torn), func(t *testing.T) {
				fs := faultfs.New(int64(n))
				fs.SetCrashAt(n, torn)
				acked := 0
				if s, err := OpenLeaseStore(storeDir, fs, testKeys); err == nil {
					for _, b := range batches {
						if _, err := s.Commit(b, t0); err != nil {
							break
						}
						acked++
					}
				}
				fs.Crash()
				s, err := OpenLeaseStore(storeDir, fs, testKeys)
				if err != nil {
					t.Fatalf("reopen after crash: %v", err)
				}
				defer s.Close()
				got := snapshot(t, s)
				ok := equalState(got, state[acked])
				if acked+1 < len(state) {
					ok = ok || equalState(got, state[acked+1])
				}
				if !ok {
					t.Fatalf("after %d acknowledged batches the table is %v", acked, got)
				}
			})
		}
	}
}
