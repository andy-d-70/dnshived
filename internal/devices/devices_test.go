// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package devices

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/dnsstore"
)

type store struct {
	t *testing.T
	s *dnsstore.Store
}

func open(t *testing.T) *store {
	t.Helper()
	keys := dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: []byte(strings.Repeat("k", 32))}}
	s, err := dnsstore.Open(t.TempDir(), dnsstore.Options{Keys: keys, Create: true, StoreID: dnsstore.ID{1}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return &store{t, s}
}

func (s *store) commit(ops []dnsstore.Op) {
	s.t.Helper()
	if len(ops) == 0 {
		return
	}
	if _, err := s.s.Commit(dnsstore.Batch{Origin: 1, Author: "t", Ops: ops}); err != nil {
		s.t.Fatal(err)
	}
}

func (s *store) do(req Request) Answer {
	s.t.Helper()
	ops, ans, err := Plan(s.s.View(), req, time.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	s.commit(ops)
	return ans
}

func (s *store) list() []Device {
	s.t.Helper()
	l, err := List(s.s.View())
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

func (s *store) kept() (reasons []string) {
	s.s.View().Range(TypeKept, func(_ dnsstore.ID, _ uint64, body []byte) bool {
		var k Kept
		if err := json.Unmarshal(body, &k); err != nil {
			s.t.Fatal(err)
		}
		reasons = append(reasons, k.Reason)
		return true
	})
	return reasons
}

func res(mac, host string) config.Reservation {
	return config.Reservation{ID: "r-" + host, MAC: mac, IP: "10.0.0.11", Hostname: host}
}

const macA, macB = "02:00:00:00:00:0a", "02:00:00:00:00:0b"

func TestPlan_TheFirstEntryWinsAndNothingIsDestroyed(t *testing.T) {
	s := open(t)
	a, changed, late := res(macA, "a"), res(macA, "a2"), res(macA, "late")
	if ans := s.do(Request{Puts: []Put{{Res: a}}}); ans.Done != 1 {
		t.Fatalf("%+v", ans)
	}
	for name, p := range map[string]Put{"unseen": {Res: late}, "stale view": {Res: late, Was: &changed}} {
		if ans := s.do(Request{Puts: []Put{p}}); ans.Done != 0 || len(ans.Left) != 1 {
			t.Fatalf("%s: %+v", name, ans)
		}
	}
	if ans := s.do(Request{Puts: []Put{{Res: changed, Was: &a}}}); ans.Done != 1 {
		t.Fatalf("replace with the right view: %+v", ans)
	}
	if ans := s.do(Request{Removes: []config.Reservation{a}}); ans.Done != 0 {
		t.Fatalf("remove with a stale view: %+v", ans)
	}
	s.do(Request{Removes: []config.Reservation{changed}})
	if len(s.list()) != 0 {
		t.Fatal("not removed")
	}
	if k, err := KeptEntries(s.s.View(), 1); err != nil || len(k) != 1 {
		t.Fatalf("kept listing: %v %v", k, err)
	}
	if got := strings.Join(s.kept(), ","); strings.Count(got, "replaced") != 1 || strings.Count(got, "removed") != 1 {
		t.Fatalf("earlier content not kept: %s", got)
	}
	if ans := s.do(Request{Puts: []Put{{Res: a, Was: &changed}}}); ans.Done != 0 || len(s.list()) != 0 {
		t.Fatalf("a removed entry came back: %+v", ans)
	}
}

func TestPlan_UnattendedWritersKeepWhatTheyCannotApply(t *testing.T) {
	s := open(t)
	s.do(Request{Puts: []Put{{Res: res(macA, "a")}}})
	bad := res(macB, "b")
	bad.IP = "not an address"
	ans := s.do(Request{KeepClashes: true, Puts: []Put{{Res: res(macA, "other")}, {Res: bad}}})
	if ans.Done != 0 || len(ans.Left) != 2 || len(s.kept()) != 2 {
		t.Fatalf("%+v kept %v", ans, s.kept())
	}
}

func TestPlan_KeepsWhatANewerVersionAdded(t *testing.T) {
	s := open(t)
	a := res(macA, "a")
	s.do(Request{Puts: []Put{{Res: a}}})
	d := s.list()[0]
	body, _, _ := s.s.View().Get(TypeDevice, d.ID)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	fields["from_later"] = json.RawMessage(`"x"`)
	b, _ := json.Marshal(fields)
	s.commit([]dnsstore.Op{{Kind: dnsstore.OpPut, Type: TypeDevice, ID: d.ID, Body: b}})
	next := res(macA, "a2")
	s.do(Request{Puts: []Put{{Res: next, Was: &a}}})
	body, _, _ = s.s.View().Get(TypeDevice, d.ID)
	if !strings.Contains(string(body), `"from_later":"x"`) || !strings.Contains(string(body), `"a2"`) {
		t.Fatalf("%s", body)
	}
}

func TestSettle_RemovesOnlyWhenEveryScopeHoldsTheReservation(t *testing.T) {
	s := open(t)
	a := res(macA, "a")
	s.do(Request{Puts: []Put{{Res: a}}})
	s.do(Request{Leaving: []config.Reservation{a}, Scopes: []string{"one", "two"}})
	c := &config.Cluster{Scopes: map[string]config.ScopeConfig{"one": {Reservations: []config.Reservation{a}}, "two": {}}}
	settle := func(pending bool, after time.Duration) {
		t.Helper()
		ops, err := Settle(s.s.View(), c, pending, time.Now().Add(after))
		if err != nil {
			t.Fatal(err)
		}
		s.commit(ops)
	}
	settle(true, time.Hour)
	if l := s.list(); len(l) != 1 || len(l[0].Leaving) != 2 {
		t.Fatalf("while the change waits the mark stays: %+v", l)
	}
	settle(false, time.Hour)
	if l := s.list(); len(l) != 1 || len(l[0].Leaving) != 0 {
		t.Fatalf("a discarded change takes the mark off and keeps the device: %+v", l)
	}
	s.do(Request{Leaving: []config.Reservation{a}, Scopes: []string{"one", "two"}})
	c.Scopes["two"] = config.ScopeConfig{Reservations: []config.Reservation{a}}
	settle(false, 0)
	if len(s.list()) != 0 || !strings.Contains(strings.Join(s.kept(), ","), "assigned") {
		t.Fatalf("list %v kept %v", s.list(), s.kept())
	}
}
