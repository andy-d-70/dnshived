// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dnshived/internal/auth"
	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs"
	"dnshived/internal/secretindex"
)

// singleCoreJournal runs the journal of a one-core cluster against the config at path, as the daemon does.
func singleCoreJournal(t *testing.T, path string) *cfgJournalRuntime {
	t.Helper()
	keys, storeID, token := cfgJournalIdentity(testPSK)
	dir := filepath.Join(t.TempDir(), "cfgjournal")
	st, err := dnsstore.Open(dir, dnsstore.Options{Keys: keys, Create: true, StoreID: storeID})
	if err != nil {
		t.Fatal(err)
	}
	node, err := dnsrepl.New(dnsrepl.Config{ID: config.RoleCore1, Membership: dnsMembership([]string{config.RoleCore1})}, st, vfs.OS{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	j := &cfgJournalRuntime{path: path, dataDir: t.TempDir(), store: st, node: node, token: token, scheme: "http", client: &http.Client{}, addrOf: func(string) (string, bool) { return "", false }, kick: make(chan struct{}, 1)}
	drv := j.build()
	drv.Start()
	deadline := time.Now().Add(10 * time.Second)
	for node.Role() != dnsrepl.Leader {
		if time.Now().After(deadline) {
			t.Fatal("the only core never took the lead")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cfgJournal.Store(j)
	t.Cleanup(func() {
		cfgJournal.Store(nil)
		drv.Stop()
		_ = st.Close()
	})
	return j
}

func officeUpdate(logLevel string) configUpdate {
	return configUpdate{
		PSK: testPSK, Platform: testPlatform(), LogLevel: logLevel, Author: "ann",
		Scopes: map[string]config.ScopeConfig{
			"office": {
				Parent: "ens19", VLANID: 100, VIP: "192.168.100.1/24",
				DHCPRange: [2]string{"192.168.100.100", "192.168.100.200"},
				Gateway:   "192.168.100.1", VRRPID: 51, PreferredWorker: config.RoleCore1,
			},
		},
	}
}

func TestConfigJournal_APushGoesThroughTheJournalOnce(t *testing.T) {
	path := writeBaseConfig(t)
	j := singleCoreJournal(t, path)
	if status, body := applyConfigUpdate(path, officeUpdate("info"), nil, nil, nil); status != http.StatusOK {
		t.Fatalf("status %d %v", status, body)
	}
	c, err := config.Load(path)
	if err != nil || !c.HasScopes() || c.LogLevel != "info" {
		t.Fatalf("not applied: %v", err)
	}
	_, rev, _, err := j.doc.Load()
	if err != nil || rev == 0 {
		t.Fatalf("the file holds journal revision %d: %v", rev, err)
	}
	if c.PSK != testPSK || c.Role != config.RoleCore1 {
		t.Fatal("own fields must stay")
	}
	if status, _ := applyConfigUpdate(path, officeUpdate("info"), nil, nil, nil); status != http.StatusOK {
		t.Fatalf("the same push again (the web sends it to every core) must succeed: %d", status)
	}
	if _, again, _, _ := j.doc.Load(); again != rev {
		t.Fatalf("the same push again must not add a change: %d -> %d", rev, again)
	}
	if status, _ := applyConfigUpdate(path, officeUpdate("debug"), nil, nil, nil); status != http.StatusOK {
		t.Fatalf("a real change: %d", status)
	}
	if c, _ := config.Load(path); c.LogLevel != "debug" || c.ConfigRevision != 2 {
		t.Fatalf("second change: level %q revision %d", c.LogLevel, c.ConfigRevision)
	}
	catchUp := officeUpdate("warn")
	catchUp.ConfigCatchUp, catchUp.ConfigRevision = true, 99
	if status, _ := applyConfigUpdate(path, catchUp, nil, nil, nil); status != http.StatusConflict {
		t.Fatalf("a catch-up push is refused while the journal runs: %d", status)
	}
}

func TestConfigJournal_InvalidResultIsRefusedAndNothingChanges(t *testing.T) {
	path := writeBaseConfig(t)
	singleCoreJournal(t, path)
	upd := officeUpdate("info")
	sc := upd.Scopes["office"]
	sc.VLANID = 9999
	upd.Scopes["office"] = sc
	if status, _ := applyConfigUpdate(path, upd, nil, nil, nil); status == http.StatusOK {
		t.Fatal("an invalid configuration must be refused")
	}
	if c, _ := config.Load(path); c.HasScopes() {
		t.Fatal("a refused change must not reach the file")
	}
}

type testCore struct {
	j   *cfgJournalRuntime
	drv *dnsrepl.Driver
	srv *httptest.Server
}

// threeCores runs the journal of a three-core cluster in one process: every core has its own configuration file,
// store and HTTP endpoint, and they replicate to each other as the daemons do.
func threeCores(t *testing.T) []*testCore {
	t.Helper()
	roles := []string{config.RoleCore1, config.RoleCore2, config.RoleCore3}
	keys, storeID, token := cfgJournalIdentity(testPSK)
	addrs := map[string]string{}
	var mu sync.Mutex
	cores := make([]*testCore, 3)
	for i, role := range roles {
		path := writeBaseConfig(t)
		c, _ := config.Load(path)
		c.Role = role
		if err := config.Save(path, c); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "cfgjournal")
		st, err := dnsstore.Open(dir, dnsstore.Options{Keys: keys, Create: true, StoreID: storeID})
		if err != nil {
			t.Fatal(err)
		}
		var peers []string
		for _, r := range roles {
			if r != role {
				peers = append(peers, r)
			}
		}
		node, err := dnsrepl.New(dnsrepl.Config{ID: role, Peers: peers, Membership: dnsMembership(roles)}, st, vfs.OS{}, dir)
		if err != nil {
			t.Fatal(err)
		}
		addrOf := func(r string) (string, bool) {
			mu.Lock()
			defer mu.Unlock()
			a, ok := addrs[r]
			return a, ok
		}
		j := &cfgJournalRuntime{path: path, dataDir: t.TempDir(), store: st, node: node, token: token, scheme: "http", client: &http.Client{Timeout: 5 * time.Second}, addrOf: addrOf, kick: make(chan struct{}, 1)}
		drv := j.build()
		mux := http.NewServeMux()
		allow := func(*http.Request) bool { return true }
		drv.RoutesAt(mux, cfgJournalReplPrefix, token, allow)
		mux.HandleFunc("POST "+cfgJournalProposePath, j.handlePropose(allow))
		mux.HandleFunc("GET "+cfgJournalSnapshotPath, j.handleSnapshot(allow))
		j.dataRoutes(mux, allow, nil)
		authMw := auth.New([]config.APIToken{{Name: "admin", Token: "admin-token-for-the-test-only-0123456789", Role: "admin"}})
		srv := httptest.NewServer(authMw.Wrap(mux))
		mu.Lock()
		addrs[role] = srv.Listener.Addr().String()
		mu.Unlock()
		cores[i] = &testCore{j: j, drv: drv, srv: srv}
	}
	for _, c := range cores {
		c.drv.Start()
	}
	t.Cleanup(func() {
		for _, c := range cores {
			c.drv.Stop()
			c.srv.Close()
			_ = c.j.store.Close()
		}
	})
	deadline := time.Now().Add(15 * time.Second)
	for {
		leaders := 0
		for _, c := range cores {
			if c.j.node.Role() == dnsrepl.Leader {
				leaders++
			}
		}
		if leaders == 1 {
			return cores
		}
		if time.Now().After(deadline) {
			t.Fatal("no single leader")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func follower(cores []*testCore) *testCore {
	for _, c := range cores {
		if c.j.node.Role() != dnsrepl.Leader {
			return c
		}
	}
	return nil
}

func TestConfigJournal_AChangeAtAFollowerReachesEveryCore(t *testing.T) {
	cores := threeCores(t)
	f := follower(cores)
	before, _ := config.Load(f.j.path)
	after, _ := config.Load(f.j.path)
	after.LogLevel = "debug"
	after.GlobalDNSRecords = []config.DNSRecord{{Name: "ntp.lan", Type: "A", Value: "10.0.0.9"}}
	lt, _ := cfgjournal.Replicated(before)
	at, _ := cfgjournal.Replicated(after)
	entries, _ := cfgjournal.FromChange(cfgJournalDoc, lt, at, 0)
	res, err := f.j.propose(cfgjournal.Meta{Author: "ann"}, entries)
	if err != nil || res.Rev == 0 {
		t.Fatalf("propose at a follower: %+v %v", res, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for _, c := range cores {
		for {
			_, _, _ = c.j.writer.Sync()
			got, _ := config.Load(c.j.path)
			if got.LogLevel == "debug" && len(got.GlobalDNSRecords) == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never got the change", got.Role)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	stale, _ := cfgjournal.FromChange(cfgJournalDoc, lt, func() any {
		x := *before
		x.LogLevel = "warn"
		r, _ := cfgjournal.Replicated(&x)
		return r
	}(), 0)
	other := follower(cores)
	if _, err := other.j.propose(cfgjournal.Meta{Author: "bob"}, stale); !errors.Is(err, cfgjournal.ErrConflict) {
		t.Fatalf("a change computed before the first one landed must be refused: %v", err)
	}
	for _, c := range cores {
		if got, _ := config.Load(c.j.path); got.LogLevel != "debug" {
			t.Fatalf("%s lost the first change: %q", got.Role, got.LogLevel)
		}
	}
}

func TestConfigJournal_StatusShowsRoleAndAppliedRevision(t *testing.T) {
	if cfgJournalStatus() != nil {
		t.Fatal("the status has no journal part while the journal is off")
	}
	path := writeBaseConfig(t)
	j := singleCoreJournal(t, path)
	if status, body := applyConfigUpdate(path, officeUpdate("info"), nil, nil, nil); status != http.StatusOK {
		t.Fatalf("push: %d %v", status, body)
	}
	st := cfgJournalStatus()
	_, rev, _, _ := j.doc.Load()
	if st == nil || st["role"] != "leader" || st["leader"] != config.RoleCore1 || st["applied_rev"] != rev || st["last_error"] != "" {
		t.Fatalf("status %v, file at %d", st, rev)
	}
}

func TestSharedDoc_TemplatesMergeByItemAndCollideOnTheSameOne(t *testing.T) {
	path := writeBaseConfig(t)
	j := singleCoreJournal(t, path)
	change := func(author string, changes []cfgjournal.Entry) int {
		raw, _ := json.Marshal(docChangeRequest{Author: author, Changes: changes})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/journal/docs/templates/changes", bytes.NewReader(raw))
		req.SetPathValue("name", "templates")
		rec := httptest.NewRecorder()
		j.handleDocChange(rec, req)
		return rec.Code
	}
	base := emptyTemplates()
	withTemplate := func(id, body string) any {
		return map[string]any{"templates": []any{map[string]any{"id": id, "name": id, "kind": "dns", "body": body}}, "option_sets": []any{}, "scope_groups": []any{}}
	}
	a, _ := cfgjournal.FromChange(templatesDoc, base, withTemplate("cams", "A"), 0)
	b, _ := cfgjournal.FromChange(templatesDoc, base, withTemplate("mics", "B"), 0)
	if change("ann", a) != http.StatusOK || change("bob", b) != http.StatusOK {
		t.Fatal("two people adding different templates on the same base must both succeed")
	}
	c, _ := cfgjournal.FromChange(templatesDoc, withTemplate("cams", "OLD"), withTemplate("cams", "C"), 0)
	if code := change("cy", c); code != http.StatusConflict {
		t.Fatalf("a change of a template someone else changed must collide: %d", code)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/journal/docs/templates", nil)
	req.SetPathValue("name", "templates")
	j.handleDocGet(rec, req)
	var ans docAnswer
	_ = json.Unmarshal(rec.Body.Bytes(), &ans)
	if !bytes.Contains(ans.Tree, []byte(`"cams"`)) || !bytes.Contains(ans.Tree, []byte(`"mics"`)) || ans.Rev == 0 {
		t.Fatalf("both templates are in the shared document: %s", ans.Tree)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/journal/docs/users", nil)
	req.SetPathValue("name", "users")
	rec = httptest.NewRecorder()
	j.handleDocGet(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatal("documents with secrets are never served through the journal")
	}
}

func TestSharedDoc_AnswerComesFromMemoryUntilTheJournalMoves(t *testing.T) {
	path := writeBaseConfig(t)
	j := singleCoreJournal(t, path)
	get := func() docAnswer {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/journal/docs/templates", nil)
		req.SetPathValue("name", "templates")
		rec := httptest.NewRecorder()
		j.handleDocGet(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET: %d %s", rec.Code, rec.Body)
		}
		var ans docAnswer
		if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
			t.Fatal(err)
		}
		return ans
	}
	withTemplate := func(id string) any {
		return map[string]any{"templates": []any{map[string]any{"id": id, "name": id, "kind": "dns", "body": "A"}}, "option_sets": []any{}, "scope_groups": []any{}}
	}
	a, _ := cfgjournal.FromChange(templatesDoc, emptyTemplates(), withTemplate("cams"), 0)
	raw, _ := json.Marshal(docChangeRequest{Author: "ann", Changes: a})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/journal/docs/templates/changes", bytes.NewReader(raw))
	req.SetPathValue("name", "templates")
	rec := httptest.NewRecorder()
	j.handleDocChange(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	first := get()

	file := j.templatesDoc.Path
	saved, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if again := get(); again.Rev != first.Rev || !bytes.Equal(again.Tree, first.Tree) {
		t.Fatalf("an idle journal answers from memory: %s", again.Tree)
	}
	if err := os.WriteFile(file, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	b, _ := cfgjournal.FromChange(templatesDoc, withTemplate("cams"), map[string]any{"templates": []any{
		map[string]any{"id": "cams", "name": "cams", "kind": "dns", "body": "A"},
		map[string]any{"id": "mics", "name": "mics", "kind": "dns", "body": "M"},
	}, "option_sets": []any{}, "scope_groups": []any{}}, 0)
	raw, _ = json.Marshal(docChangeRequest{Author: "bob", Changes: b})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/journal/docs/templates/changes", bytes.NewReader(raw))
	req.SetPathValue("name", "templates")
	rec = httptest.NewRecorder()
	j.handleDocChange(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("second change: %d %s", rec.Code, rec.Body)
	}
	if after := get(); after.Rev <= first.Rev || !bytes.Contains(after.Tree, []byte(`"mics"`)) {
		t.Fatalf("a change moves the journal and the next answer shows it: rev %d -> %d %s", first.Rev, after.Rev, after.Tree)
	}
}

func TestSharedDoc_SecretIndexOrdersFirstWinsAndHoldsOnlyHashes(t *testing.T) {
	path := writeBaseConfig(t)
	j := singleCoreJournal(t, path)
	post := func(changes []cfgjournal.Entry) int {
		raw, _ := json.Marshal(docChangeRequest{Author: "core1", Changes: changes})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/journal/docs/secret-index/changes", bytes.NewReader(raw))
		req.SetPathValue("name", secretIndexDoc)
		rec := httptest.NewRecorder()
		j.handleDocChange(rec, req)
		return rec.Code
	}
	tree := emptySecretIndex()
	before := map[string][]byte{"user/bob": []byte(`{"name":"bob","password_hash":"h1"}`)}
	a := map[string][]byte{"user/bob": []byte(`{"name":"bob","password_hash":"h2"}`)}
	b := map[string][]byte{"user/bob": []byte(`{"name":"bob","password_hash":"h3"}`)}
	first, err := secretindex.Plan(tree, "users", before, a, nil, "core1", time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := secretindex.Plan(tree, "users", before, b, nil, "core2", time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	if code := post(first); code != http.StatusOK {
		t.Fatalf("first change: %d", code)
	}
	if code := post(second); code != http.StatusConflict {
		t.Fatalf("a second change from the same version is refused: %d", code)
	}
	ans, err := j.docAnswerFor(secretIndexDoc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ans.Tree, []byte("h2")) || !bytes.Contains(ans.Tree, []byte(secretindex.Hash(a["user/bob"]))) {
		t.Fatalf("the index holds the hash of the winner and no content: %s", ans.Tree)
	}
	prev := cfgJournal.Swap(j)
	st := cfgJournalStatus()
	cfgJournal.Store(prev)
	if docs, _ := st["docs"].([]string); len(docs) == 0 || docs[0] != secretIndexDoc {
		t.Fatalf("status lists the shared documents: %v", st["docs"])
	}
}
