// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package leasesvc

import (
	"testing"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsstore"
)

func restorePass(t *testing.T, st *dnsstore.Store, leases []RestoreLease, now time.Time) RestoreStats {
	t.Helper()
	writes, stats := RestoreWrites(st.View(), leases, office, now)
	commit(t, st, Gate(st.View(), writes, now.UnixMilli()))
	return stats
}

func restored(mac, ip string, expiry time.Time) RestoreLease {
	return RestoreLease{Scope: "office", MAC: mac, IP: ip, Hostname: "laptop", LeaseSecs: 3600, ExpiresAt: expiry.Unix()}
}

func TestRestore_EmptyStoreAndRepeat(t *testing.T) {
	st := openStore(t)
	a := restored("00:00:00:00:00:0a", "10.0.10.100", t0.Add(time.Hour))
	a.ClientID = "ff01"
	b := restored("00:00:00:00:00:0b", "10.9.9.9", t0.Add(time.Hour))
	b.Scope = "not-configured-yet"
	old := RestoreLease{MAC: "00:00:00:00:00:0c", IP: "10.0.10.102", ExpiresAt: t0.Add(time.Hour).Unix()}
	leases := []RestoreLease{a, b, old, restored("00:00:00:00:00:0d", "10.0.10.103", t0.Add(-time.Second))}
	if s := restorePass(t, st, leases, t0); s.Restored != 3 || s.Expired != 1 {
		t.Fatalf("%+v", s)
	}
	l := leaseAt(t, st, 100)
	if l.ClientKey != "\xff\x01" || l.Hostname != "laptop" || l.Expiry != t0.Add(time.Hour).UnixMilli() || l.Start != t0.UnixMilli() {
		t.Fatalf("restored %+v", l)
	}
	if l := leaseAt(t, st, 102); l.ClientKey != "\x01\x00\x00\x00\x00\x00\x0c" {
		t.Fatalf("an old backup's lease: %+v", l)
	}
	rev := st.View().Rev()
	if s := restorePass(t, st, leases, t0); s.Current != 3 || s.Restored != 0 || st.View().Rev() != rev {
		t.Fatalf("a repeat writes nothing: %+v", s)
	}
}

func TestRestore_NeverUndoesLaterDecisions(t *testing.T) {
	const macA = "00:00:00:00:00:0a"
	keyA, keyB := "\x01\x00\x00\x00\x00\x00\x0a", "\x01\x00\x00\x00\x00\x00\x0b"
	held := t0.Add(2 * time.Hour)
	for name, tc := range map[string]struct {
		now  dhcpserver.Lease
		want func(RestoreStats) bool
		keep bool
	}{
		"another client holds it":  {lease(keyB, 100, dhcpserver.StateActive, held), func(s RestoreStats) bool { return s.Conflicts == 1 }, true},
		"same client holds it":     {lease(keyA, 100, dhcpserver.StateActive, held), func(s RestoreStats) bool { return s.Current == 1 }, true},
		"released since":           {lease(keyA, 100, dhcpserver.StateReleased, held), func(s RestoreStats) bool { return s.Superseded == 1 }, true},
		"declined since":           {lease(keyB, 100, dhcpserver.StateDeclined, held), func(s RestoreStats) bool { return s.Superseded == 1 }, true},
		"another client's expired": {lease(keyB, 100, dhcpserver.StateActive, t0.Add(-time.Hour)), func(s RestoreStats) bool { return s.Restored == 1 }, false},
		"client moved since":       {lease(keyA, 101, dhcpserver.StateActive, held), func(s RestoreStats) bool { return s.Superseded == 1 }, true},
	} {
		t.Run(name, func(t *testing.T) {
			st := openStore(t)
			was := tc.now
			was.HWAddr = []byte{0, 0, 0, 0, 0, was.ClientKey[len(was.ClientKey)-1]}
			commit(t, st, Gate(st.View(), []dhcpserver.OutboxOp{write(was, 0)}, t0.UnixMilli()))
			s := restorePass(t, st, []RestoreLease{restored(macA, "10.0.10.100", t0.Add(time.Hour))}, t0)
			if !tc.want(s) {
				t.Fatalf("%+v", s)
			}
			if tc.keep {
				if got := leaseAt(t, st, was.IP[3]); got.ClientKey != was.ClientKey || got.Expiry != was.Expiry || got.State != was.State {
					t.Fatalf("the newer lease changed: %+v", got)
				}
				return
			}
			if got := leaseAt(t, st, 100); got.ClientKey != keyA {
				t.Fatalf("not restored: %+v", got)
			}
			if n := st.View().CountOf(dhcpserver.RowHistory); n != 1 {
				t.Fatalf("the replaced lease must be in the history, have %d rows", n)
			}
		})
	}
}

func TestRestore_BadEntries(t *testing.T) {
	st := openStore(t)
	exp := t0.Add(time.Hour)
	bad := restored("00:00:00:00:00:0a", "10.0.10.100", exp)
	bad.ClientID = "zz"
	evil := restored("00:00:00:00:00:0e", "10.0.10.104", exp)
	evil.Hostname = "a\n192.0.2.1 bank"
	if s := restorePass(t, st, []RestoreLease{evil}, t0); s.Restored != 1 || leaseAt(t, st, 104).Hostname != "" {
		t.Fatalf("a name with a line break must not be kept: %+v", s)
	}
	s := restorePass(t, st, []RestoreLease{bad, restored("x", "10.0.10.101", exp), restored("00:00:00:00:00:0b", "no", exp),
		{MAC: "00:00:00:00:00:0c", IP: "192.0.2.1", ExpiresAt: exp.Unix()}}, t0)
	if s.Unsupported != 3 || s.NoScope != 1 || s.Restored != 0 {
		t.Fatalf("%+v", s)
	}
}
