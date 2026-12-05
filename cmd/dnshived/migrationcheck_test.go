// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnshived/internal/activation"
	"dnshived/internal/backup"
	"dnshived/internal/config"
)

func goodFacts(t *testing.T) migrationFacts {
	t.Helper()
	cfg := &config.Cluster{
		ClusterID: "c1", NodeID: "core-1", Role: config.RoleCore1, PSK: "0123456789abcdef0123456789abcdef", DataDir: t.TempDir(),
		Scopes: map[string]config.ScopeConfig{"a": {DHCPLocalServer: true, VIP: "192.0.2.1/24"}},
	}
	now := time.Now()
	return migrationFacts{
		cfg: cfg, onDisk: cfg, cfgState: cfgVerified, stable: true, state: "STABLE",
		backups: []backup.Info{{ModTime: now.Add(-time.Hour)}}, freeBytes: 10 << 30, leaseStore: true, now: now,
	}
}

func statusOf(checks []migrationCheck, id string) string {
	for _, c := range checks {
		if c.ID == id {
			return c.Status
		}
	}
	return ""
}

func TestCheckNode(t *testing.T) {
	good := checkNode(goodFacts(t))
	for _, c := range good.Checks {
		if c.Status == checkFail {
			t.Errorf("%s failed on a healthy node: %s", c.ID, c.Detail)
		}
	}
	if good.Trial == nil || good.DocumentHash == "" || good.KeyFingerprint == "" {
		t.Fatalf("node = %+v", good)
	}
	for id, spoil := range map[string]func(*migrationFacts){
		"node_state":      func(f *migrationFacts) { f.stable = false },
		"config_verified": func(f *migrationFacts) { f.cfgState = cfgUnverified },
		"files_current":   func(f *migrationFacts) { c := *f.cfg; c.LogLevel = "debug"; f.onDisk = &c },
		"pending_changes": func(f *migrationFacts) { f.staged = true },
		"backup":          func(f *migrationFacts) { f.backups = []backup.Info{{ModTime: f.now.Add(-48 * time.Hour)}} },
		"disk_space":      func(f *migrationFacts) { f.freeBytes = 1 << 20 },
		"dns_source":      func(f *migrationFacts) { f.dnsFromDB = true },
		"database_keys": func(f *migrationFacts) {
			if err := os.WriteFile(filepath.Join(f.cfg.DataDir, "db-keys.json"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		f := goodFacts(t)
		spoil(&f)
		if got := statusOf(checkNode(f).Checks, id); got != checkFail {
			t.Errorf("%s = %q, want fail", id, got)
		}
	}
}

func TestCheckCluster(t *testing.T) {
	self := migrationNode{Node: "core-1", DocumentHash: "d", KeyFingerprint: "k", Checks: []migrationCheck{{ID: "x", Status: checkWarn}}}
	peer := migrationNode{Node: "core-2", DocumentHash: "d", KeyFingerprint: "k"}
	active := activation.Result{Active: true}
	run := func(v activation.Result, answers map[string]migrationNode) migrationReport {
		return checkCluster(self, v, []string{"p"}, answers, map[string]string{"p": "no answer"})
	}
	if rep := run(active, map[string]migrationNode{"p": peer}); !rep.Ready {
		t.Errorf("warnings must not block: %+v", rep)
	}
	if rep := run(active, nil); rep.Ready || statusOf(rep.Cluster, "all_cores_answer") != checkFail {
		t.Error("a silent core must block")
	}
	if rep := run(activation.Result{}, map[string]migrationNode{"p": peer}); rep.Ready {
		t.Error("an older core must block")
	}
	other := peer
	other.DocumentHash = "e"
	if rep := run(active, map[string]migrationNode{"p": other}); rep.Ready || statusOf(rep.Cluster, "same_document") != checkFail {
		t.Error("a differing configuration must block")
	}
	other = peer
	other.KeyFingerprint = ""
	if rep := run(active, map[string]migrationNode{"p": other}); rep.Ready || statusOf(rep.Cluster, "same_keys") != checkFail {
		t.Error("a missing key must block")
	}
	other = peer
	other.Checks = []migrationCheck{{ID: "backup", Status: checkFail}}
	if rep := run(active, map[string]migrationNode{"p": other}); rep.Ready {
		t.Error("a failed check on a peer must block")
	}
}

func TestStorageGuard(t *testing.T) {
	cur := &config.Cluster{DataDir: t.TempDir(), Peers: []string{"a", "b"}}
	view := func(addr string, format int) peerView {
		return peerView{Addr: addr, Reachable: true, Known: true, StorageFormat: format}
	}
	g := &storageGuard{}
	if got := g.evaluate(cur, []peerView{view("a", 0), view("b", 0)}); got != "" {
		t.Fatalf("held on files: %q", got)
	}
	if g.evaluate(cur, []peerView{view("a", 1), view("b", 0)}) == "" {
		t.Fatal("a peer on a newer storage must hold this node")
	}
	restarted := &storageGuard{}
	if restarted.evaluate(cur, nil) == "" {
		t.Fatal("the hold must survive a restart without peers")
	}
	if restarted.evaluate(cur, []peerView{view("b", 0)}) == "" {
		t.Fatal("one old peer alone must not release the hold")
	}
	if got := restarted.evaluate(cur, []peerView{view("a", 0), view("b", 0)}); got != "" {
		t.Fatalf("every peer is back on files: %q", got)
	}
	if got := (&storageGuard{}).evaluate(cur, nil); got != "" {
		t.Fatalf("the marker stayed: %q", got)
	}
	if err := os.WriteFile(filepath.Join(cur.DataDir, storageMarkerName), []byte("?"), 0o600); err != nil {
		t.Fatal(err)
	}
	if (&storageGuard{}).evaluate(cur, nil) == "" {
		t.Error("an unreadable marker must hold")
	}
}

func TestFetchMigrationNode(t *testing.T) {
	status, body := http.StatusOK, `{"node":"core-2","document_hash":"d"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/migration/check/local" || r.Header.Get("Authorization") != "Bearer t" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	n, err := fetchMigrationNode(srv.Client(), "http", addr, "t")
	if err != nil || n.Node != "core-2" || n.DocumentHash != "d" {
		t.Fatalf("n = %+v, err = %v", n, err)
	}
	status = http.StatusNotFound
	if _, err := fetchMigrationNode(srv.Client(), "http", addr, "t"); err == nil || !strings.Contains(err.Error(), "without this check") {
		t.Errorf("an older peer: %v", err)
	}
	status, body = http.StatusOK, "<html>"
	if _, err := fetchMigrationNode(srv.Client(), "http", addr, "t"); err == nil {
		t.Error("an unreadable answer must be an error")
	}
}
