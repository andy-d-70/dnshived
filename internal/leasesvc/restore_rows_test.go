// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package leasesvc

import (
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

func rowBodies(st *dnsstore.Store, typ uint8) (out [][]byte) {
	st.View().Range(typ, func(_ dnsstore.ID, _ uint64, body []byte) bool {
		out = append(out, append([]byte(nil), body...))
		return true
	})
	return out
}

func TestRestoreRows_HistoryAndConflictsRoundTrip(t *testing.T) {
	keyB := "\x01\x00\x00\x00\x00\x00\x0b"
	old := openStore(t)
	commit(t, old, Gate(old.View(), []dhcpserver.OutboxOp{write(lease("\x01\x00\x00\x00\x00\x00\x0a", 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0)}, t0.UnixMilli()))
	commit(t, old, Gate(old.View(), []dhcpserver.OutboxOp{write(lease(keyB, 100, dhcpserver.StateActive, t0.Add(time.Hour)), 0)}, t0.UnixMilli()))
	ended := lease(keyB, 101, dhcpserver.StateReleased, t0)
	ended.Ended, ended.EndReason = t0.UnixMilli(), dhcpserver.EndReused
	commit(t, old, Gate(old.View(), []dhcpserver.OutboxOp{{Type: dhcpserver.RowHistory, ID: dhcpserver.HistoryRowID(&ended), Body: ended.Encode()}}, t0.UnixMilli()))
	history, conflicts := rowBodies(old, dhcpserver.RowHistory), rowBodies(old, dhcpserver.RowConflict)
	if len(history) != 1 || len(conflicts) != 1 {
		t.Fatalf("source has %d history, %d conflict rows", len(history), len(conflicts))
	}

	st := openStore(t)
	writes, skipped := RestoreRows(st.View(), history, append(conflicts, []byte{0xff}))
	if len(writes) != 2 || skipped != 1 {
		t.Fatalf("%d writes, %d skipped", len(writes), skipped)
	}
	o := Gate(st.View(), writes, t0.UnixMilli())
	if len(o.Conflicts) != 0 {
		t.Fatalf("refused: %v", o.Conflicts)
	}
	commit(t, st, o)
	if len(rowBodies(st, dhcpserver.RowHistory)) != 1 || len(rowBodies(st, dhcpserver.RowConflict)) != 1 || len(rowBodies(st, dhcpserver.RowLease)) != 0 {
		t.Fatal("rows not restored as they were")
	}
	if again, _ := RestoreRows(st.View(), history, conflicts); len(again) != 0 {
		t.Fatalf("a repeat would write %d rows", len(again))
	}
}
