// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"dnshived/internal/activation"
	"dnshived/internal/backup"
	"dnshived/internal/cfgjournal"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/datarows"
	"dnshived/internal/datastore"
	"dnshived/internal/dnsdata"
	"dnshived/internal/fsm"
)

// The migration check says whether a cluster could move its data into the database without danger. It changes
// nothing: the only thing written is a scratch database that is removed again.

const (
	checkOK   = "ok"
	checkWarn = "warn"
	checkFail = "fail"

	migrationBackupMaxAge = 24 * time.Hour
	migrationMinFree      = 512 << 20
	migrationPeerTimeout  = 2 * time.Minute
)

type migrationCheck struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type migrationNode struct {
	Node    string `json:"node"`
	Role    string `json:"role"`
	Version string `json:"version"`
	// DocumentHash and KeyFingerprint must be equal on every core.
	DocumentHash   string                `json:"document_hash,omitempty"`
	KeyFingerprint string                `json:"key_fingerprint,omitempty"`
	Trial          *datarows.TrialReport `json:"trial,omitempty"`
	Checks         []migrationCheck      `json:"checks"`
}

type migrationReport struct {
	// Ready is true when no check failed. It never starts a migration.
	Ready     bool             `json:"ready"`
	CheckedAt time.Time        `json:"checked_at"`
	Cluster   []migrationCheck `json:"cluster"`
	Nodes     []migrationNode  `json:"nodes"`
}

// migrationFacts is what one core knows about itself.
type migrationFacts struct {
	cfg        *config.Cluster
	onDisk     *config.Cluster
	cfgState   string
	cfgReason  string
	stable     bool
	state      string
	staged     bool
	stagedErr  error
	backups    []backup.Info
	backupErr  error
	freeBytes  uint64
	freeErr    error
	dnsFromDB  bool
	leaseStore bool
	now        time.Time
}

func firstFew(items []string) string {
	if len(items) > 3 {
		return strings.Join(items[:3], "; ") + fmt.Sprintf("; and %d more", len(items)-3)
	}
	return strings.Join(items, "; ")
}

// checkNode runs the checks of one core.
func checkNode(f migrationFacts) migrationNode {
	cfg := f.cfg
	n := migrationNode{Node: cfg.NodeID, Role: cfg.Role, Version: version}
	add := func(id, status, format string, a ...any) {
		n.Checks = append(n.Checks, migrationCheck{ID: id, Status: status, Detail: fmt.Sprintf(format, a...)})
	}

	if f.stable {
		add("node_state", checkOK, "the node is stable")
	} else {
		add("node_state", checkFail, "the node is %s, not stable", f.state)
	}
	if f.cfgState == cfgVerified {
		add("config_verified", checkOK, "the configuration is verified against the peers")
	} else {
		add("config_verified", checkFail, "the configuration is %q: %s", f.cfgState, f.cfgReason)
	}

	doc, err := cfgjournal.Replicated(cfg)
	var want []byte
	if err == nil {
		want, err = datarows.Canonical(doc)
	}
	if err != nil {
		add("document", checkFail, "the configuration cannot be read as a document: %v", err)
		return n
	}
	sum := sha256.Sum256(want)
	n.DocumentHash = hex.EncodeToString(sum[:])

	var disk []byte
	if f.onDisk != nil {
		if d, err := cfgjournal.Replicated(f.onDisk); err == nil {
			disk, _ = datarows.Canonical(d)
		}
	}
	if disk != nil && string(disk) == string(want) {
		add("files_current", checkOK, "the files hold what the daemon runs")
	} else {
		add("files_current", checkFail, "the files differ from what the daemon runs (edited by hand?); restart the daemon")
	}

	keys, err := databaseKeys(cfg)
	if err != nil {
		add("database_keys", checkFail, "%v", err)
	} else {
		n.KeyFingerprint = keys.Fingerprint()
		add("database_keys", checkOK, "the database key file is usable")
		rep, err := datarows.Trial(dataDir(cfg), keys.Journal.Keys(), doc)
		if err != nil {
			add("trial_run", checkFail, "writing the configuration to a database and reading it back failed: %v", err)
		} else {
			n.Trial = &rep
			add("trial_run", checkOK, "%d rows (%d KiB) written and read back unchanged in %s", rep.Rows, rep.Bytes>>10, rep.Took.Round(time.Millisecond))
		}
	}

	switch {
	case f.stagedErr != nil:
		add("pending_changes", checkFail, "pending changes cannot be read: %v", f.stagedErr)
	case f.staged:
		add("pending_changes", checkFail, "there are pending changes; commit or discard them")
	default:
		add("pending_changes", checkOK, "nothing is pending")
	}

	var newest time.Time
	for _, b := range f.backups {
		if b.ModTime.After(newest) {
			newest = b.ModTime
		}
	}
	switch {
	case f.backupErr != nil:
		add("backup", checkFail, "backups cannot be listed: %v", f.backupErr)
	case newest.IsZero():
		add("backup", checkFail, "there is no backup; take one")
	case f.now.Sub(newest) > migrationBackupMaxAge:
		add("backup", checkFail, "the newest backup is from %s; take a new one", newest.UTC().Format(time.RFC3339))
	default:
		add("backup", checkOK, "newest backup %s", newest.UTC().Format(time.RFC3339))
	}

	need := uint64(migrationMinFree)
	if n.Trial != nil {
		need = max(need, 20*uint64(n.Trial.Bytes))
	}
	switch {
	case f.freeErr != nil:
		add("disk_space", checkFail, "free space cannot be read: %v", f.freeErr)
	case f.freeBytes < need:
		add("disk_space", checkFail, "%d MiB free in the data directory, %d MiB needed", f.freeBytes>>20, need>>20)
	default:
		add("disk_space", checkOK, "%d MiB free", f.freeBytes>>20)
	}

	if f.dnsFromDB {
		add("dns_source", checkFail, "DNS is answered from the DNS database, so the files are not the source of the DNS records")
	} else {
		add("dns_source", checkOK, "the files are the source of the DNS records")
	}

	_, mig := dnsdata.MigrateOps(cfg)
	var attention []string
	attention = append(attention, mig.Skipped...)
	if d := len(cfg.SuppressedDNSRecords()); d > 0 {
		attention = append(attention, fmt.Sprintf("%d disabled DNS records, which the DNS database cannot hold yet", d))
	}
	if len(mig.DomainTTLs) > 0 {
		attention = append(attention, "domain default TTLs that would no longer apply: "+strings.Join(mig.DomainTTLs, ", "))
	}
	if len(attention) > 0 {
		add("dns_records", checkWarn, "to solve before DNS records become database records: %s", firstFew(attention))
	} else {
		add("dns_records", checkOK, "every DNS record can become a database record")
	}

	if conflicts := cfg.DataConflicts(); len(conflicts) > 0 {
		msgs := make([]string, len(conflicts))
		for i, c := range conflicts {
			msgs[i] = c.Message
		}
		sort.Strings(msgs)
		add("data_conflicts", checkWarn, "%s", firstFew(msgs))
	} else {
		add("data_conflicts", checkOK, "no duplicate or conflicting entries")
	}

	own := 0
	for _, sc := range cfg.Scopes {
		if sc.DHCPLocalServer {
			own++
		}
	}
	switch {
	case own < len(cfg.Scopes):
		add("dhcp_server", checkWarn, "dnsmasq still serves DHCP for %d of %d scopes", len(cfg.Scopes)-own, len(cfg.Scopes))
	case !f.leaseStore:
		add("dhcp_server", checkWarn, "the lease database is off")
	default:
		add("dhcp_server", checkOK, "every scope is served by the own DHCP server")
	}
	if f.leaseStore {
		add("lease_backup", checkWarn, "backups do not hold the lease database yet")
	}
	return n
}

// checkCluster compares the cores. answers maps each configured peer to its report or to why there is none.
func checkCluster(self migrationNode, versions activation.Result, peers []string, answers map[string]migrationNode, problems map[string]string) migrationReport {
	rep := migrationReport{Nodes: []migrationNode{self}}
	add := func(id, status, format string, a ...any) {
		rep.Cluster = append(rep.Cluster, migrationCheck{ID: id, Status: status, Detail: fmt.Sprintf(format, a...)})
	}
	var silent []string
	for _, addr := range peers {
		if n, ok := answers[addr]; ok {
			rep.Nodes = append(rep.Nodes, n)
			continue
		}
		silent = append(silent, addr+" ("+problems[addr]+")")
	}
	if len(silent) > 0 {
		add("all_cores_answer", checkFail, "no result from %s", strings.Join(silent, ", "))
	} else {
		add("all_cores_answer", checkOK, "%d of %d cores answered", len(rep.Nodes), len(peers)+1)
	}
	if versions.Active {
		add("versions", checkOK, "every core runs %s or newer", versions.Required)
	} else {
		var blocking []string
		for _, b := range versions.Blocking {
			blocking = append(blocking, b.Name+" ("+b.Reason+")")
		}
		add("versions", checkFail, "every core needs %s or newer; waiting for %s", versions.Required, strings.Join(blocking, ", "))
	}
	same := func(id, what string, value func(migrationNode) string) {
		var differ []string
		for _, n := range rep.Nodes {
			if value(n) == "" || value(n) != value(self) {
				differ = append(differ, n.Node)
			}
		}
		if len(differ) > 0 {
			add(id, checkFail, "%s differs or is missing on %s", what, strings.Join(differ, ", "))
			return
		}
		add(id, checkOK, "%s is the same on every core that answered", what)
	}
	same("same_document", "the configuration", func(n migrationNode) string { return n.DocumentHash })
	same("same_keys", "the database key", func(n migrationNode) string { return n.KeyFingerprint })

	rep.Ready = true
	for _, c := range rep.Cluster {
		rep.Ready = rep.Ready && c.Status != checkFail
	}
	for _, n := range rep.Nodes {
		for _, c := range n.Checks {
			rep.Ready = rep.Ready && c.Status != checkFail
		}
	}
	return rep
}

// migrationRun keeps one trial run per core at a time.
var migrationRun sync.Mutex

type migrationChecker struct {
	path     string
	machine  *fsm.Machine
	observer *cluster.Observer
}

func (m migrationChecker) local() migrationNode {
	cfg := currentConfig.Load()
	f := migrationFacts{cfg: cfg, now: time.Now()}
	f.onDisk, _ = datastore.Load(m.path)
	f.cfgState, f.cfgReason, _ = outage.view()
	snap := m.machine.Snapshot()
	f.state, f.stable = string(snap.State), snap.State == fsm.StateStable
	if j := cfgJournal.Load(); j != nil {
		cfgWriteMu.Lock()
		_, _, f.staged, f.stagedErr = j.candidateLocked(dataDir(cfg))
		cfgWriteMu.Unlock()
	} else {
		_, f.staged, f.stagedErr = loadCandidateConfig(dataDir(cfg))
	}
	f.backups, f.backupErr = backup.List(dataDir(cfg))
	var fs syscall.Statfs_t
	if f.freeErr = syscall.Statfs(dataDir(cfg), &fs); f.freeErr == nil {
		f.freeBytes = fs.Bavail * uint64(fs.Bsize)
	}
	f.dnsFromDB = dnsConfigFrozen()
	f.leaseStore = leaseStoreEnabled()
	return checkNode(f)
}

func (m migrationChecker) all() migrationReport {
	cfg := currentConfig.Load()
	scheme := "http"
	if cfg.TLSEnabled() {
		scheme = "https"
	}
	token := anyAPIToken(cfg.APITokens)
	client := &http.Client{Transport: clusterStatusHTTPClient.Transport, Timeout: migrationPeerTimeout, CheckRedirect: clusterStatusHTTPClient.CheckRedirect}

	answers, problems := map[string]migrationNode{}, map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, addr := range cfg.Peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := fetchMigrationNode(client, scheme, addr, token)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				problems[addr] = err.Error()
				return
			}
			answers[addr] = n
		}()
	}
	self := m.local()
	versions := evaluateActivation(m.observer, activation.DatabaseKeyVersion)
	wg.Wait()
	rep := checkCluster(self, versions, cfg.Peers, answers, problems)
	rep.CheckedAt = time.Now().UTC()
	return rep
}

// blocking lists the failed checks that stop a migration. A missing or old backup does not: the migration takes one
// on every core itself, and stops if that fails.
func (rep migrationReport) blocking() []string {
	var failed []string
	for _, c := range rep.Cluster {
		if c.Status == checkFail {
			failed = append(failed, c.Detail)
		}
	}
	for _, n := range rep.Nodes {
		for _, c := range n.Checks {
			if c.Status == checkFail && c.ID != "backup" {
				failed = append(failed, n.Role+": "+c.Detail)
			}
		}
	}
	return failed
}

// beforeMigration refuses a migration while a check fails or a core is too old for it.
func (m migrationChecker) beforeMigration() error {
	if v := evaluateActivation(m.observer, activation.DatabaseSourceVersion); !v.Active {
		var waiting []string
		for _, b := range v.Blocking {
			waiting = append(waiting, b.Name+" ("+b.Reason+")")
		}
		return fmt.Errorf("every core needs %s or newer; waiting for %s", v.Required, strings.Join(waiting, ", "))
	}
	if !migrationRun.TryLock() {
		return errors.New("a migration check is already running on this core")
	}
	defer migrationRun.Unlock()
	rep := m.all()
	failed := rep.blocking()
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("the migration check fails: %s", strings.Join(failed, "; "))
}

func fetchMigrationNode(client *http.Client, scheme, addr, token string) (n migrationNode, err error) {
	req, err := http.NewRequest(http.MethodGet, scheme+"://"+addr+"/api/v1/migration/check/local", nil)
	if err != nil {
		return n, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return n, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return n, fmt.Errorf("runs a version without this check")
	}
	if resp.StatusCode != http.StatusOK {
		return n, fmt.Errorf("answered %s", resp.Status)
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&n); err != nil {
		return n, err
	}
	return n, nil
}

func (m migrationChecker) routes(mux *http.ServeMux, admin func(http.HandlerFunc) http.HandlerFunc) {
	one := func(run func() any) http.HandlerFunc {
		return admin(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if !migrationRun.TryLock() {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "a migration check is already running on this core"})
				return
			}
			defer migrationRun.Unlock()
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(migrationPeerTimeout + 30*time.Second))
			writeJSON(w, http.StatusOK, run())
		})
	}
	mux.HandleFunc("/api/v1/migration/check/local", one(func() any { return m.local() }))
	mux.HandleFunc("/api/v1/migration/check", one(func() any { return m.all() }))
}
