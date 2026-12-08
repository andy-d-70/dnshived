// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package datadb

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"

	"dnshived/internal/datarows"
	"dnshived/internal/dnsstore"
)

func testKeys() dnsstore.Keys {
	return dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: make([]byte, 32)}}
}

func open(t *testing.T, dir string) *dnsstore.Store {
	t.Helper()
	st, err := dnsstore.Open(dir, dnsstore.Options{Keys: testKeys(), Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func apply(t *testing.T, st *dnsstore.Store, doc any) int {
	t.Helper()
	ops, err := Changes(st.View(), doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range Batches(ops) {
		if _, err := st.Commit(dnsstore.Batch{Origin: 1, Ops: b}); err != nil {
			t.Fatal(err)
		}
	}
	return len(ops)
}

func sum(t *testing.T, doc any) string {
	t.Helper()
	s, err := Sum(doc)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func randomDoc(r *rand.Rand) map[string]any {
	scopes := map[string]any{}
	for range r.IntN(6) {
		var res []any
		for range r.IntN(5) {
			res = append(res, map[string]any{"mac": fmt.Sprintf("aa:%02x", r.IntN(200)), "ip": fmt.Sprintf("10.0.0.%d", r.IntN(250))})
		}
		sc := map[string]any{"vlan_id": r.IntN(4000), "reservations": res}
		if r.IntN(3) == 0 {
			sc["dhcp_range"] = []any{"10.0.0.1", "10.0.0.9"}
		}
		scopes[fmt.Sprintf("s%d", r.IntN(8))] = sc
	}
	var domains []any
	for i := range r.IntN(3) {
		var recs []any
		for range r.IntN(6) {
			recs = append(recs, map[string]any{"host": fmt.Sprintf("h%d", r.IntN(10)), "type": "A", "value": fmt.Sprint(r.IntN(100))})
		}
		domains = append(domains, map[string]any{"name": fmt.Sprintf("d%d.lan", i), "records": recs})
	}
	return map[string]any{"schema_version": 1, "scopes": scopes, "local_domains": domains}
}

// Whatever changes between two documents, the rows must give back the newest one exactly, also after a restart.
func TestRowsFollowTheDocument(t *testing.T) {
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 1))
	dir := t.TempDir()
	st := open(t, dir)
	for i := range 200 {
		doc := randomDoc(r)
		apply(t, st, doc)
		got, err := Document(st.View())
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if sum(t, got) != sum(t, doc) {
			t.Fatalf("step %d: the rows hold another document", i)
		}
		if n := apply(t, st, doc); n != 0 {
			t.Fatalf("step %d: %d operations for an unchanged document", i, n)
		}
		if i%50 == 49 {
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			st = open(t, dir)
			got, err := Document(st.View())
			if err != nil || sum(t, got) != sum(t, doc) {
				t.Fatalf("step %d after reopening: %v", i, err)
			}
		}
	}
}

func TestState(t *testing.T) {
	st := open(t, t.TempDir())
	if s, err := Read(st.View()); err != nil || s.State != Files {
		t.Fatalf("empty store: %+v %v", s, err)
	}
	put := func(s State) {
		op, err := StateOp(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Commit(dnsstore.Batch{Origin: 1, Ops: []dnsstore.Op{op}}); err != nil {
			t.Fatal(err)
		}
	}
	put(State{State: Database, Layout: datarows.Layout})
	if s, err := Read(st.View()); err != nil || s.State != Database {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []State{{State: "newer"}, {State: Database, Layout: datarows.Layout + 1}} {
		put(bad)
		if _, err := Read(st.View()); !errors.Is(err, ErrState) {
			t.Fatalf("%+v must be refused, got %v", bad, err)
		}
	}
}

func TestBatchesKeepEveryOperationInOrder(t *testing.T) {
	ops := make([]dnsstore.Op, 2*batchOps+7)
	for i := range ops {
		ops[i].Body = []byte{byte(i)}
	}
	n := 0
	for _, b := range Batches(ops) {
		if len(b) > batchOps {
			t.Fatalf("batch of %d", len(b))
		}
		for _, op := range b {
			if op.Body[0] != byte(n) {
				t.Fatal("order")
			}
			n++
		}
	}
	if n != len(ops) {
		t.Fatalf("%d of %d", n, len(ops))
	}
}
