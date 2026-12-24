// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnshived/internal/config"
)

func useDrafts(t *testing.T) *draftStore {
	t.Helper()
	s := openDraftStore(filepath.Join(t.TempDir(), "web-drafts.json"))
	old := dnsDrafts
	dnsDrafts = s
	t.Cleanup(func() { dnsDrafts = old })
	return s
}

func addDraft(t *testing.T, s *draftStore, d dnsDraft) {
	t.Helper()
	if err := s.add(d); err != nil {
		t.Fatal(err)
	}
}

func syncDrafts(t *testing.T, from, to *draftStore) {
	t.Helper()
	data, err := from.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := to.merge(data); err != nil {
		t.Fatal(err)
	}
}

func TestDrafts_TwoInstancesLoseNothing(t *testing.T) {
	a := openDraftStore(filepath.Join(t.TempDir(), "a.json"))
	b := openDraftStore(filepath.Join(t.TempDir(), "b.json"))
	addDraft(t, a, dnsDraft{Domain: "office.lan", Op: draftAdd, New: "A|one|192.0.2.1", Author: "anna"})
	addDraft(t, b, dnsDraft{Domain: "office.lan", Op: draftAdd, New: "A|two|192.0.2.2", Author: "ben"})
	syncDrafts(t, a, b)
	syncDrafts(t, b, a)
	if len(a.open()) != 2 || len(b.open()) != 2 {
		t.Fatalf("open: %d and %d, want both on both", len(a.open()), len(b.open()))
	}

	id := a.open()[0].ID
	stale, err := b.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.end([]string{id}, draftDiscarded, "anna"); err != nil {
		t.Fatal(err)
	}
	if err := a.merge(stale); err != nil {
		t.Fatal(err)
	}
	if len(a.open()) != 1 {
		t.Errorf("an older copy must not reopen a discarded draft: %+v", a.open())
	}
	syncDrafts(t, a, b)
	if len(b.open()) != 1 {
		t.Errorf("the discard must reach the other instance: %+v", b.open())
	}
	if again := openDraftStore(a.path); len(again.items) != 2 || len(again.open()) != 1 {
		t.Errorf("after a restart: %d entries, %d open; the discarded one is kept", len(again.items), len(again.open()))
	}
}

func TestDrafts_DamagedFileIsNeverOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "web-drafts.json")
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openDraftStore(path)
	if err := s.add(dnsDraft{Domain: "office.lan", Op: draftAdd, New: "A|one|192.0.2.1"}); err == nil {
		t.Fatal("a save on a damaged file must be refused")
	}
	if got, _ := os.ReadFile(path); string(got) != "{broken" {
		t.Errorf("the file was changed: %q", got)
	}
}

func TestDrafts_MergeRefusesInvalidEntries(t *testing.T) {
	s := openDraftStore(filepath.Join(t.TempDir(), "d.json"))
	for _, raw := range []string{"nonsense", `{"drafts":[{"id":"x","domain":"d","op":"drop"}]}`, `{"drafts":[{"id":"x","domain":"d","op":"add"}]}`} {
		if err := s.merge([]byte(raw)); !isInvalidDoc(err) {
			t.Errorf("merge(%s) = %v, want an invalid document", raw, err)
		}
	}
}

func TestApplyDrafts_MovedRecordStaysADraft(t *testing.T) {
	domains := []config.LocalDomain{
		{Name: "office.lan", Records: []config.LocalDomainHost{{Host: "nas", Type: "A", Value: "192.0.2.150"}}},
		{Name: "copy.lan", ForkedFrom: "office.lan"},
	}
	res := applyDrafts(domains, []dnsDraft{
		{ID: "1", Domain: "office.lan", Op: draftEdit, Old: "A|nas|192.0.2.5", New: "A|nas|192.0.2.6"},
		{ID: "2", Domain: "office.lan", Op: draftAdd, New: "A|two|192.0.2.2"},
		{ID: "3", Domain: "gone.lan", Op: draftAdd, New: "A|x|192.0.2.3"},
		{ID: "4", Domain: "copy.lan", Op: draftAdd, New: "A|x|192.0.2.3"},
	})
	if len(res.Applied) != 1 || res.Applied[0] != "2" || len(res.Refused) != 3 {
		t.Fatalf("applied %v refused %v", res.Applied, res.Refused)
	}
	if res.Domains[0].Records[0].Value != "192.0.2.150" || len(res.Domains[1].Records) != 2 || len(domains[0].Records) != 1 {
		t.Errorf("result %+v, input %+v", res.Domains, domains)
	}
}

func TestViewDrafts_MarksOwnAndOthers(t *testing.T) {
	s := useDrafts(t)
	cluster := config.Cluster{LocalDomains: []config.LocalDomain{{Name: "office.lan", Records: []config.LocalDomainHost{
		{Host: "one", Type: "A", Value: "192.0.2.1"}, {Host: "two", Type: "A", Value: "192.0.2.2"}, {Host: "three", Type: "A", Value: "192.0.2.3"},
	}}}}
	addDraft(t, s, dnsDraft{Domain: "office.lan", Op: draftDelete, Old: "A|one|192.0.2.1", Author: "me"})
	addDraft(t, s, dnsDraft{Domain: "office.lan", Op: draftEdit, Old: "A|two|192.0.2.2", New: "A|two|192.0.2.20", Author: "me"})
	addDraft(t, s, dnsDraft{Domain: "office.lan", Op: draftEdit, Old: "A|three|192.0.2.3", New: "A|three|192.0.2.30", Author: "anna"})
	v := viewDrafts(cluster, "me", "office.lan")
	marks := v.Marks["office.lan"]
	if marks["A|one|192.0.2.1"].Class != "del" || marks["A|two|192.0.2.20"].Label != "changed" || !strings.Contains(marks["A|three|192.0.2.3"].Label, "anna") {
		t.Errorf("marks = %+v", marks)
	}
	if n := len(v.Cluster.LocalDomains[0].Records); n != 3 {
		t.Errorf("records shown = %d, a drafted delete stays listed", n)
	}
	if v.Bar == nil || v.Bar.Total != 2 || v.Bar.Here != 2 || len(v.Bar.Others) != 1 {
		t.Errorf("bar = %+v", v.Bar)
	}

	addDraft(t, s, dnsDraft{Domain: "office.lan", Op: draftEdit, Old: "A|three|192.0.2.99", New: "A|three|192.0.2.31", Author: "me"})
	v = viewDrafts(cluster, "me", "office.lan")
	if m := v.Marks["office.lan"]["A|three|192.0.2.3"]; m.Label != "changed meanwhile" || v.Bar.Total != 2 || len(v.Bar.Refused) != 1 {
		t.Errorf("a moved record is marked and not counted: %+v, bar %+v", m, v.Bar)
	}
}

func TestDraftsSync_NeedsTheSharedTokenAndAnswersMerged(t *testing.T) {
	s := useDrafts(t)
	addDraft(t, s, dnsDraft{Domain: "office.lan", Op: draftAdd, New: "A|mine|192.0.2.1", Author: "anna"})
	ref := newConfigRef(&WebConfig{Nodes: []NodeConfig{{Name: "a", AdminToken: strings.Repeat("t", 40)}}})
	post := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, draftsPath, strings.NewReader(`{"drafts":[{"id":"x","domain":"office.lan","op":"add","new":"A|theirs|192.0.2.2","author":"ben","at":1}]}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handleDraftsSync(ref)(w, r)
		return w
	}
	if w := post("wrong"); w.Code != http.StatusUnauthorized || len(s.open()) != 1 {
		t.Fatalf("without the token: %d, %d drafts", w.Code, len(s.open()))
	}
	if w := post(nodesSharedToken(ref.Load())); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "mine") || !strings.Contains(w.Body.String(), "theirs") {
		t.Errorf("with the token: %d %s", w.Code, w.Body.String())
	}
}

func TestApplyDrafts_ManyStepsOnOneName(t *testing.T) {
	domains := []config.LocalDomain{{Name: "office.lan", Records: []config.LocalDomainHost{
		{Host: "one", Type: "A", Value: "192.0.2.1"}, {Host: "two", Type: "A", Value: "192.0.2.2"},
	}}}
	res := applyDrafts(domains, []dnsDraft{
		{ID: "1", Domain: "office.lan", Op: draftDelete, Old: "A|one|192.0.2.1"},
		{ID: "2", Domain: "office.lan", Op: draftAdd, New: "CNAME|one|two.office.lan."},
		{ID: "3", Domain: "office.lan", Op: draftEdit, Old: "A|two|192.0.2.2", New: "A|three|192.0.2.3"},
		{ID: "4", Domain: "office.lan", Op: draftEdit, Old: "A|three|192.0.2.3", New: "A|three|192.0.2.4"},
		{ID: "5", Domain: "office.lan", Op: draftAdd, New: "A|two|192.0.2.5"},
		{ID: "6", Domain: "office.lan", Op: draftAdd, New: "A|one|192.0.2.6"},
	})
	if len(res.Applied) != 5 || res.Refused["6"] == nil {
		t.Fatalf("applied %v refused %v", res.Applied, res.Refused)
	}
	var got []string
	for _, r := range res.Domains[0].Records {
		got = append(got, formatDomainHostLine(r))
	}
	want := "A|three|192.0.2.4 CNAME|one|two.office.lan. A|two|192.0.2.5"
	if strings.Join(got, " ") != want || domains[0].Records[0].Host != "one" {
		t.Errorf("records %q, want %q; input %+v", got, want, domains[0].Records)
	}
}

func TestDraftsChecksum_SameListSameSum(t *testing.T) {
	a := openDraftStore(filepath.Join(t.TempDir(), "a.json"))
	b := openDraftStore(filepath.Join(t.TempDir(), "b.json"))
	if a.checksum() != b.checksum() {
		t.Fatal("two empty lists must compare equal")
	}
	addDraft(t, a, dnsDraft{Domain: "office.lan", Op: draftAdd, New: "A|one|192.0.2.1"})
	if a.checksum() == b.checksum() {
		t.Fatal("a new draft must change the sum")
	}
	syncDrafts(t, a, b)
	if a.checksum() != b.checksum() || openDraftStore(b.path).checksum() != a.checksum() {
		t.Errorf("after the exchange and a restart the sums must match")
	}
}

func TestDraftsExpire_InstancesMeetAgain(t *testing.T) {
	a := openDraftStore(filepath.Join(t.TempDir(), "a.json"))
	b := openDraftStore(filepath.Join(t.TempDir(), "b.json"))
	addDraft(t, a, dnsDraft{Domain: "office.lan", Op: draftAdd, New: "A|one|192.0.2.1"})
	syncDrafts(t, a, b)
	old := time.Now().Add(-endedDraftsKept - time.Hour).UnixMilli()
	for id, d := range a.items {
		d.State, d.Ended = draftStaged, old
		a.items[id] = d
	}
	if err := a.expire(); err != nil {
		t.Fatal(err)
	}
	if len(a.items) != 0 || openDraftStore(a.path).checksum() != a.checksum() {
		t.Fatalf("an expired entry stays: %+v", a.items)
	}
	if err := a.expire(); err != nil {
		t.Fatal(err)
	}
}

func TestWithoutReservedNames(t *testing.T) {
	useDrafts(t)
	live := config.Cluster{
		Scopes:       map[string]config.ScopeConfig{"a": {Reservations: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "192.0.2.10", Hostname: "printer"}}}},
		LocalDomains: []config.LocalDomain{{Name: "office.lan"}},
	}
	addr, _ := fakeCore(t, live)
	ref := newConfigRef(&WebConfig{})
	nodes := []NodeConfig{{Name: "a", Addr: addr}}
	free, taken, err := withoutReservedNames(ref, nodes, []dnsDraft{
		{ID: "1", Domain: "office.lan", Op: draftAdd, New: "A|printer|192.0.2.1"},
		{ID: "2", Domain: "office.lan", Op: draftAdd, New: "A|other|192.0.2.2"},
		{ID: "3", Domain: "office.lan", Op: draftDelete, Old: "A|printer|192.0.2.3"},
	})
	if err != nil || len(free) != 2 || len(taken) != 1 || !strings.Contains(taken[0], "reservation") {
		t.Fatalf("free %+v taken %q err %v", free, taken, err)
	}
}

func TestDraftsExchange_OlderInstanceIsNamed(t *testing.T) {
	useDrafts(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<!doctype html>")) }))
	t.Cleanup(srv.Close)
	// The sibling's address comes from the node's host and this instance's own listen port and TLS setting.
	addr := strings.TrimPrefix(srv.URL, "https://")
	cfg := &WebConfig{ListenAddr: addr, TLSCert: "c", TLSKey: "k", Nodes: []NodeConfig{{Name: "a", AdminToken: strings.Repeat("t", 40)}}}
	n := NodeConfig{Name: "b", Addr: addr}
	for _, f := range []func(*WebConfig, NodeConfig) error{exchangeDrafts, compareDrafts} {
		if err := f(cfg, n); !errors.Is(err, errNoDraftsThere) {
			t.Errorf("err = %v", err)
		}
	}
}
