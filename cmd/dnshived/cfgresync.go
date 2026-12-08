// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"dnshived/internal/auth"
	"dnshived/internal/backup"
	"dnshived/internal/cfgjournal"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/datastore"
	"dnshived/internal/loglevel"
)

const (
	cfgJournalSnapshotPath = "/internal/cfgjournal/snapshot"
	cfgJournalRebasePath   = "/api/v1/cfgjournal/rebase"
	resyncRetryEvery       = 30 * time.Second
	maxSnapshotBody        = 16 << 20
)

type journalDoc struct {
	name string
	w    *cfgjournal.Writer
	t    cfgjournal.Target
}

func (j *cfgJournalRuntime) docs() []journalDoc {
	return []journalDoc{
		{cfgJournalDoc, j.writer, j.doc},
		{cfgjournal.PendingDoc, j.pendingWriter, j.pendingDoc},
		{templatesDoc, j.templatesWriter, j.templatesDoc},
		{secretIndexDoc, j.secretIdxWriter, j.secretIdxDoc},
		{platformRolesDoc, j.platformRolesWriter, j.platformRolesDoc},
	}
}

func (j *cfgJournalRuntime) docNamed(name string) (journalDoc, bool) {
	for _, d := range j.docs() {
		if d.name == name {
			return d, true
		}
	}
	return journalDoc{}, false
}

// resyncState is what the status reports about a document that stopped following the journal.
type resyncState struct {
	State  string    `json:"state"` // "done", "waiting" (no healthy core yet), "braked" (a person decides)
	From   string    `json:"from,omitempty"`
	Items  int       `json:"items,omitempty"`
	Backup string    `json:"backup,omitempty"`
	Why    string    `json:"why,omitempty"`
	At     time.Time `json:"at"`
}

type resyncBook struct {
	mu    sync.Mutex
	state map[string]resyncState
	tried map[string]time.Time
}

var resyncs = resyncBook{state: map[string]resyncState{}, tried: map[string]time.Time{}}

func (b *resyncBook) set(doc string, s resyncState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev := b.state[doc]
	b.state[doc] = s
	if prev.State != s.State || prev.Why != s.Why {
		switch s.State {
		case "done":
			loglevel.Infof("[CFGJOURNAL:RESYNC] %s follows the journal again: took %s's copy; %d item(s) of this core differed and are kept in the conflict log; the old content is in %s", doc, s.From, s.Items, s.Backup)
		default:
			loglevel.Warnf("[CFGJOURNAL:RESYNC] %s stopped following the journal and is not resynced (%s): %s", doc, s.State, s.Why)
		}
	}
}

func (b *resyncBook) snapshot() map[string]resyncState {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.state) == 0 {
		return nil
	}
	out := make(map[string]resyncState, len(b.state))
	for k, v := range b.state {
		out[k] = v
	}
	return out
}

// settled drops a waiting or braked state once the document follows the journal again.
func (b *resyncBook) settled(doc string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s, ok := b.state[doc]; ok && s.State != "done" {
		delete(b.state, doc)
		loglevel.Infof("[CFGJOURNAL:RESYNC] %s follows the journal again", doc)
	}
}

// due rate-limits resync attempts per document.
func (b *resyncBook) due(doc string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.tried[doc]) < resyncRetryEvery {
		return false
	}
	b.tried[doc] = now
	return true
}

func (j *cfgJournalRuntime) chainAt(rev uint64) ([32]byte, bool) {
	if rev > j.store.CommitIndex() {
		return [32]byte{}, false
	}
	_, c, ok := j.store.ChainAt(rev)
	return c, ok
}

// resyncLocked brings a document whose replay stopped at a conflict back onto the journal from a core that applies it
// without errors (see cfgjournal.Writer.Resync). It reports whether the document was replaced. The caller holds
// cfgWriteMu.
func (j *cfgJournalRuntime) resyncLocked(d journalDoc) bool {
	if !resyncs.due(d.name, time.Now()) {
		return false
	}
	own, err := datastore.Load(j.path)
	if err != nil {
		resyncs.set(d.name, resyncState{State: "waiting", At: time.Now(), Why: "read the own configuration: " + err.Error()})
		return false
	}
	self := own.Role
	var why []string
	for _, role := range allCoreRoles {
		if role == self {
			continue
		}
		snap, err := j.fetchSnapshot(role, d.name)
		if err != nil {
			why = append(why, fmt.Sprintf("%s: %v", role, err))
			continue
		}
		brake := cfgjournal.Brake(cfgjournal.DefaultBrake)
		author := "resync from " + role
		if snap.DecidedBy != "" {
			brake, author = nil, fmt.Sprintf("resync from %s (state set by %s)", role, snap.DecidedBy)
		}
		bak, err := j.keepOldCopy(d)
		if err != nil {
			why = append(why, "keep the old file: "+err.Error())
			break
		}
		res, err := d.w.Resync(snap, cfgjournal.Meta{Author: author, Origin: 3, TimeMs: time.Now().UnixMilli()}, j.chainAt, brake, j.forwardKept)
		if errors.Is(err, cfgjournal.ErrResyncBrake) {
			resyncs.set(d.name, resyncState{State: "braked", From: role, Items: len(res.Changed), Backup: bak, At: time.Now(),
				Why: fmt.Sprintf("taking %s's copy would change %d of %d items; an administrator decides (rebase)", role, len(res.Changed), res.Total)})
			return false
		}
		if err != nil {
			why = append(why, fmt.Sprintf("%s: %v", role, err))
			continue
		}
		if snap.DecidedBy != "" {
			marks := loadRebased(j.dataDir)
			marks[d.name] = rebaseMark{Rev: snap.Rev, By: snap.DecidedBy, At: time.Now().UTC()}
			if err := saveRebased(j.dataDir, marks); err != nil {
				loglevel.Warnf("[CFGJOURNAL:RESYNC] took the copy decided by %s, but could not note that for the other cores: %v", snap.DecidedBy, err)
			}
		}
		resyncs.set(d.name, resyncState{State: "done", From: role, Items: len(res.Changed), Backup: bak, At: time.Now()})
		return true
	}
	resyncs.set(d.name, resyncState{State: "waiting", At: time.Now(), Why: fmt.Sprintf("no core offers a usable copy: %v", why)})
	return false
}

// keepOldCopy writes the document's whole current content (own fields and secrets included) next to the journal
// data before a resync replaces it.
func (j *cfgJournalRuntime) keepOldCopy(d journalDoc) (string, error) {
	var raw []byte
	var err error
	if d.name == cfgJournalDoc {
		var c *config.Cluster
		if c, err = datastore.Load(j.path); err == nil {
			raw, err = json.MarshalIndent(c, "", "  ")
		}
	} else {
		var tree any
		if tree, _, _, err = d.t.Load(); err == nil {
			raw, err = json.MarshalIndent(tree, "", "  ")
		}
	}
	if err != nil {
		return "", err
	}
	dir := filepath.Join(j.dataDir, "cfgjournal-resync")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%s.json", d.name, time.Now().UTC().Format("20060102T150405.000Z")))
	return path, writeFileDurable(path, raw)
}

func writeFileDurable(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (j *cfgJournalRuntime) fetchSnapshot(role, doc string) (cfgjournal.Snapshot, error) {
	addr, ok := j.addrOf(role)
	if !ok {
		return cfgjournal.Snapshot{}, errors.New("not reachable")
	}
	req, err := http.NewRequest(http.MethodGet, j.scheme+"://"+addr+cfgJournalSnapshotPath+"?doc="+url.QueryEscape(doc), nil)
	if err != nil {
		return cfgjournal.Snapshot{}, err
	}
	req.Header.Set(cfgJournalTokenHeader, j.token)
	resp, err := j.client.Do(req)
	if err != nil {
		return cfgjournal.Snapshot{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotBody))
	if err != nil {
		return cfgjournal.Snapshot{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return cfgjournal.Snapshot{}, fmt.Errorf("HTTP %d: %.200s", resp.StatusCode, raw)
	}
	var s cfgjournal.Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return cfgjournal.Snapshot{}, err
	}
	return s, nil
}

// handleSnapshot offers a document to a core that stopped following the journal, only while this core applies the
// journal without errors.
func (j *cfgJournalRuntime) handleSnapshot(allow func(*http.Request) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allow(r) || subtle.ConstantTimeCompare([]byte(r.Header.Get(cfgJournalTokenHeader)), []byte(j.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		d, ok := j.docNamed(r.URL.Query().Get("doc"))
		if !ok {
			http.Error(w, "unknown document", http.StatusNotFound)
			return
		}
		if decommissioning.Load() {
			http.Error(w, "this core is leaving the cluster", http.StatusConflict)
			return
		}
		j.errMu.Lock()
		lastErr := j.lastErr
		j.errMu.Unlock()
		if lastErr != "" {
			http.Error(w, "this core does not follow the journal either: "+lastErr, http.StatusConflict)
			return
		}
		snap, err := d.w.Export(j.chainAt)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if m, ok := loadRebased(j.dataDir)[d.name]; ok && snap.Rev >= m.Rev {
			snap.DecidedBy = m.By
		}
		writeJSON(w, http.StatusOK, snap)
	}
}

type rebaseMark struct {
	Rev uint64    `json:"rev"`
	By  string    `json:"by"`
	At  time.Time `json:"at"`
}

func rebasedPath(dataDir string) string { return filepath.Join(dataDir, "cfgjournal-rebased.json") }

func loadRebased(dataDir string) map[string]rebaseMark {
	m := map[string]rebaseMark{}
	if raw, err := os.ReadFile(rebasedPath(dataDir)); err == nil {
		_ = json.Unmarshal(raw, &m)
	}
	return m
}

type rebaseRequest struct {
	Actor    string `json:"actor"`
	Password string `json:"password,omitempty"`
	Confirm  bool   `json:"confirm"`
}

// handleRebase is the administrator's way out when no core applies the journal without errors: every document of
// this core that stopped at a conflict is declared the cluster's state at the journal's current position. A backup
// is taken first; the other stuck cores then take this core's copy (their own values go to the conflict log).
func (j *cfgJournalRuntime) handleRebase(authMw *auth.Middleware, observer *cluster.Observer) http.HandlerFunc {
	return authMw.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		var req rebaseRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || !req.Confirm || req.Actor == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "send {\"actor\": ..., \"confirm\": true}"})
			return
		}
		if s, err := datadb.Read(j.store.View()); err != nil || s.State == datadb.Database {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "the database is the source of the configuration; switch back to the files first"})
			return
		}
		cfg := currentConfig.Load()
		pw := req.Password
		if pw == "" {
			pw = cfg.BackupPassword
		}
		if pw == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a backup is taken first: set a backup password or send one"})
			return
		}
		cfgWriteMu.Lock()
		defer cfgWriteMu.Unlock()
		plaintext, err := json.MarshalIndent(backupPayloadFor(cfg, j.ag, observer), "", "  ")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "backup: " + err.Error()})
			return
		}
		info, err := backup.Create(j.dataDir, pw, plaintext, "before the journal rebase by "+req.Actor, false)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "backup: " + err.Error()})
			return
		}
		rebased, head, err := j.rebaseLocked(req.Actor)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "rebased": rebased, "backup": info.Name})
			return
		}
		if len(rebased) > 0 {
			loglevel.Warnf("[CFGJOURNAL:REBASE] %s declared this core's %v the cluster's state at journal revision %d (backup %s)", req.Actor, rebased, head, info.Name)
		}
		j.seenRev = 0
		j.poke()
		writeJSON(w, http.StatusOK, map[string]any{"rebased": rebased, "rev": head, "backup": info.Name})
	})
}

// rebaseLocked declares every document of this core that stopped at a conflict the cluster's state at the journal's
// committed position, and notes it for the other cores. The caller holds cfgWriteMu and has taken a backup.
func (j *cfgJournalRuntime) rebaseLocked(actor string) (rebased []string, head uint64, err error) {
	head = j.store.CommitIndex()
	marks := loadRebased(j.dataDir)
	for _, d := range j.docs() {
		if _, _, serr := d.w.Sync(); !errors.As(serr, new(*cfgjournal.ConflictError)) {
			continue
		}
		tree, rev, sum, lerr := d.t.Load()
		if lerr == nil && head > rev {
			lerr = d.t.Write(tree, rev, head, sum, 0)
		}
		if lerr != nil {
			return rebased, head, fmt.Errorf("rebase %s: %w", d.name, lerr)
		}
		marks[d.name] = rebaseMark{Rev: head, By: actor, At: time.Now().UTC()}
		rebased = append(rebased, d.name)
	}
	if len(rebased) == 0 {
		return nil, head, nil
	}
	if werr := saveRebased(j.dataDir, marks); werr != nil {
		loglevel.Warnf("[CFGJOURNAL:REBASE] the rebase is done, but the note for the other cores was not saved (%v): they resync with the usual limit", werr)
	}
	return rebased, head, nil
}

func saveRebased(dataDir string, marks map[string]rebaseMark) error {
	raw, err := json.Marshal(marks)
	if err != nil {
		return err
	}
	tmp := rebasedPath(dataDir) + ".tmp"
	_ = os.Remove(tmp)
	if err := writeFileDurable(tmp, raw); err != nil {
		return err
	}
	return os.Rename(tmp, rebasedPath(dataDir))
}
