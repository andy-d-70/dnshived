// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dnshived/internal/auth"
	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/dnsrepl"
)

func resetResyncs(t *testing.T) {
	t.Helper()
	resyncs = resyncBook{state: map[string]resyncState{}, tried: map[string]time.Time{}}
	t.Cleanup(func() { resyncs = resyncBook{state: map[string]resyncState{}, tried: map[string]time.Time{}} })
}

func logLevelOf(t *testing.T, c *testCore) any {
	t.Helper()
	tree, _, _, err := c.j.doc.Load()
	if err != nil {
		t.Fatal(err)
	}
	return tree.(map[string]any)["log_level"]
}

// diverge makes c's configuration hold value outside the journal, with a matching stamp: what the faulty voter
// counts left on the lab cores.
func diverge(t *testing.T, c *testCore, value string) {
	t.Helper()
	tree, rev, sum, err := c.j.doc.Load()
	if err != nil {
		t.Fatal(err)
	}
	tree.(map[string]any)["log_level"] = value
	if err := c.j.doc.Write(tree, rev, rev, sum, 0); err != nil {
		t.Fatal(err)
	}
}

func leaderOf(t *testing.T, cores []*testCore) (*testCore, []*testCore) {
	t.Helper()
	var others []*testCore
	var lead *testCore
	for _, c := range cores {
		if c.j.node.Role() == dnsrepl.Leader {
			lead = c
		} else {
			others = append(others, c)
		}
	}
	return lead, others
}

func commitLogLevel(t *testing.T, lead *testCore, to string) uint64 {
	t.Helper()
	old, _ := json.Marshal(logLevelOf(t, lead))
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	res, err := lead.j.writer.Propose(cfgjournal.Meta{Author: "ann"}, []cfgjournal.Entry{{Doc: cfgJournalDoc, Path: "log_level", Old: old, New: []byte(`"` + to + `"`)}})
	if err != nil {
		t.Fatal(err)
	}
	return res.Rev
}

func syncUntil(t *testing.T, c *testCore, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("not reached; status %+v", resyncs.snapshot())
		}
		resyncs.mu.Lock()
		resyncs.tried = map[string]time.Time{}
		resyncs.mu.Unlock()
		cfgWriteMu.Lock()
		c.j.seenRev = 0
		_, _ = c.j.syncLocked()
		cfgWriteMu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
}

func keptBy(t *testing.T, c *testCore, author string) []cfgjournal.Record {
	t.Helper()
	recs, err := cfgjournal.Since(c.j.store.View(), 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []cfgjournal.Record
	for _, r := range recs {
		if r.Doc == cfgjournal.ConflictDoc(cfgJournalDoc) && strings.HasPrefix(r.Author, author) {
			out = append(out, r)
		}
	}
	return out
}

func TestResync_AStuckCoreTakesAHealthyCoresCopyAndKeepsItsOwnValue(t *testing.T) {
	resetResyncs(t)
	cores := threeCores(t)
	lead, others := leaderOf(t, cores)
	stuck := others[0]
	diverge(t, stuck, "trace")
	commitLogLevel(t, lead, "debug")
	syncUntil(t, stuck, func() bool { return logLevelOf(t, stuck) == "debug" })
	if st := resyncs.snapshot()[cfgJournalDoc]; st.State != "done" || st.Items != 1 || st.Backup == "" {
		t.Fatalf("status %+v", st)
	}
	syncUntil(t, stuck, func() bool { return len(keptBy(t, stuck, "resync from")) == 1 })
	k := keptBy(t, stuck, "resync from")[0]
	if string(k.New) != `"trace"` || string(k.Old) != `"debug"` {
		t.Fatalf("the stuck core's own value must be kept: %+v", k)
	}
}

func TestResync_NoHealthyCoreWaitsThenARebaseLetsTheOthersFollow(t *testing.T) {
	resetResyncs(t)
	cores := threeCores(t)
	lead, others := leaderOf(t, cores)
	a, b := others[0], others[1]
	diverge(t, a, "trace")
	diverge(t, b, "error")
	commitLogLevel(t, lead, "debug")
	lead.j.errMu.Lock()
	lead.j.lastErr = "simulated: this core is stuck too"
	lead.j.errMu.Unlock()
	syncUntil(t, a, func() bool { return resyncs.snapshot()[cfgJournalDoc].State == "waiting" })
	if logLevelOf(t, a) != "trace" {
		t.Fatal("without a healthy core nothing may change")
	}

	cfgWriteMu.Lock()
	rebased, head, err := a.j.rebaseLocked("admin-ann")
	cfgWriteMu.Unlock()
	if err != nil || len(rebased) != 1 || rebased[0] != cfgJournalDoc || head == 0 {
		t.Fatalf("rebase: %v %d %v", rebased, head, err)
	}
	syncUntil(t, a, func() bool {
		a.j.errMu.Lock()
		defer a.j.errMu.Unlock()
		return a.j.lastErr == ""
	})
	if logLevelOf(t, a) != "trace" {
		t.Fatal("the rebased core keeps its own configuration")
	}
	syncUntil(t, b, func() bool { return logLevelOf(t, b) == "trace" })
	syncUntil(t, b, func() bool { return len(keptBy(t, b, "resync from")) > 0 })
	ks := keptBy(t, b, "resync from")
	if len(ks) != 1 || !strings.Contains(ks[0].Author, "state set by admin-ann") || string(ks[0].New) != `"error"` {
		t.Fatalf("b's own value kept, the operator named: %+v", ks)
	}
	if m := loadRebased(b.j.dataDir)[cfgJournalDoc]; m.By != "admin-ann" {
		t.Fatalf("a core that took the decided copy passes the decision on: %+v", m)
	}
	lead.j.errMu.Lock()
	lead.j.lastErr = ""
	lead.j.errMu.Unlock()
	rev := commitLogLevel(t, lead, "info")
	syncUntil(t, b, func() bool { return logLevelOf(t, b) == "info" })
	bc, err := config.Load(b.j.path)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := a.j.fetchSnapshot(bc.Role, cfgJournalDoc)
	if err != nil || snap.Rev < rev || snap.DecidedBy != "admin-ann" {
		t.Fatalf("a later copy on the same history still carries the decision: rev %d (commit %d) by %q, %v", snap.Rev, rev, snap.DecidedBy, err)
	}
}

func TestSnapshotRoute_RefusesWithoutTokenAndWhileStuck(t *testing.T) {
	resetResyncs(t)
	cores := threeCores(t)
	c := cores[0]
	get := func(token string) int {
		req, _ := http.NewRequest(http.MethodGet, "http://"+c.srv.Listener.Addr().String()+cfgJournalSnapshotPath+"?doc="+cfgJournalDoc, nil)
		if token != "" {
			req.Header.Set(cfgJournalTokenHeader, token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(""); code != http.StatusForbidden {
		t.Errorf("without the cluster token: %d", code)
	}
	c.j.errMu.Lock()
	c.j.lastErr = "stuck"
	c.j.errMu.Unlock()
	if code := get(c.j.token); code != http.StatusConflict {
		t.Errorf("a stuck core must not offer its copy: %d", code)
	}
}

func TestRebaseRoute_NeedsAdminConfirmationActorAndABackupPassword(t *testing.T) {
	j := &cfgJournalRuntime{}
	prev := currentConfig.Load()
	currentConfig.Store(&config.Cluster{Role: config.RoleCore1})
	t.Cleanup(func() { currentConfig.Store(prev) })
	mw := auth.New([]config.APIToken{
		{Name: "op", Token: "admin-token-for-the-test-only-0123456789", Role: "admin"},
		{Name: "ro", Token: "readonly-token-for-the-test-only-012345", Role: "readonly"},
	})
	h := mw.Wrap(j.handleRebase(mw, nil))
	call := func(token, body string) int {
		req := httptest.NewRequest(http.MethodPost, cfgJournalRebasePath, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := call("readonly-token-for-the-test-only-012345", `{"actor":"ann","confirm":true}`); code != http.StatusForbidden {
		t.Errorf("a read-only token: %d", code)
	}
	for _, body := range []string{`{}`, `{"actor":"ann"}`, `{"confirm":true}`, `{"actor":"ann","confirm":true,"extra":1}`, `{"actor":"ann","confirm":true}`} {
		if code := call("admin-token-for-the-test-only-0123456789", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d (the last one: no backup password, so no rebase)", body, code)
		}
	}
}
