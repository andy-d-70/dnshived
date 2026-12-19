// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"dnshived/internal/auth"
	"dnshived/internal/cfgjournal"
	"dnshived/internal/config"
	"dnshived/internal/datadb"
	"dnshived/internal/datarows"
	"dnshived/internal/datastore"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/dnsstore"
	"dnshived/internal/loglevel"
)

const (
	dataSourceMarker = "data-source"
	dataPeerPrefix   = "/internal/datadb/"
	dataOrigin       = 7
	dataVerifyWait   = 20 * time.Second
	keptCopies       = 20
	dataVerifyEvery  = 10 * time.Minute
)

var dataMigration sync.Mutex

// dataSourceIsDatabase says whether this core last ran with the rows as the source. Such a core needs the journal even
// without its switch file: writes that went only to the files would later be replaced from the rows.
func dataSourceIsDatabase(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, dataSourceMarker))
	return err == nil
}

// refusingStore refuses every change while the database that is the source cannot be opened.
type refusingStore struct{ datastore.Files }

var errDataUnavailable = errors.New("the configuration database of this core cannot be opened; changes are refused")

func (refusingStore) Save(string, *config.Cluster) error        { return errDataUnavailable }
func (refusingStore) SavePending(string, *config.Cluster) error { return errDataUnavailable }
func (refusingStore) DiscardPending(string) error               { return errDataUnavailable }

func (j *cfgJournalRuntime) ownConfig() *config.Cluster {
	if j.liveConfig != nil {
		return j.liveConfig()
	}
	return currentConfig.Load()
}

func (j *cfgJournalRuntime) commitOps(ops []dnsstore.Op, author string) error {
	for _, batch := range datadb.Batches(ops) {
		ctx, cancel := context.WithTimeout(context.Background(), proposeWait)
		_, err := j.drv.Propose(ctx, dnsstore.Batch{Origin: dataOrigin, Author: author, TimeMs: time.Now().UnixMilli(), Ops: batch})
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

func (j *cfgJournalRuntime) commitState(s datadb.State) error {
	s.TimeMs = time.Now().UnixMilli()
	op, err := datadb.StateOp(s)
	if err != nil {
		return err
	}
	return j.commitOps([]dnsstore.Op{op}, s.Author)
}

// rowOps belongs to the batch of every configuration change. While the rows are the source it keeps them equal to the
// resulting document and touches the state row, which marks up to which change the rows are current.
func (j *cfgJournalRuntime) rowOps(tree any) ([]dnsstore.Op, error) {
	v := j.store.View()
	s, err := datadb.Read(v)
	if err != nil || s.State != datadb.Database {
		return nil, err
	}
	ops, err := datadb.Changes(v, tree)
	if err != nil {
		return nil, err
	}
	s.TimeMs = time.Now().UnixMilli()
	op, err := datadb.StateOp(s)
	if err != nil {
		return nil, err
	}
	return append(ops, op), nil
}

// rowsStale is true when the journal holds configuration changes the rows do not include: a version without the
// database wrote them, so the files are newer than the rows.
func rowsStale(v *dnsstore.View) (bool, error) {
	recs, err := cfgjournal.Since(v, datadb.StateRev(v))
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.Doc == cfgJournalDoc {
			return true, nil
		}
	}
	return false, nil
}

// rowsDocument is the document of the rows in the form this core's file would hold it, and its hash.
func (j *cfgJournalRuntime) rowsDocument(v *dnsstore.View) (doc any, sum string, err error) {
	if doc, err = datadb.Document(v); err != nil {
		return nil, "", err
	}
	c, err := j.doc.Candidate(doc)
	if err != nil {
		c, err = cfgjournal.CandidateOver(j.ownConfig(), doc)
	}
	if err != nil {
		return nil, "", err
	}
	own, err := cfgjournal.Replicated(c)
	if err != nil {
		return nil, "", err
	}
	sum, err = datadb.Sum(own)
	return doc, sum, err
}

func (j *cfgJournalRuntime) fileSum() (string, error) {
	v, _, err := datastore.Memo(j.path, "rows", func(c *config.Cluster) (any, error) {
		t, err := cfgjournal.Replicated(c)
		if err != nil {
			return "", err
		}
		return datadb.Sum(t)
	})
	if err != nil {
		return "", err
	}
	return v.(string), nil
}

// markDataSource remembers the source across restarts. The peers are told nothing: the files are written with every
// change, so a core that does not know the database still serves current data, and holding it would stop a two-core
// cluster altogether.
func (j *cfgJournalRuntime) markDataSource(database bool) error {
	marker := filepath.Join(j.dataDir, dataSourceMarker)
	if !database {
		if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return config.ReplaceFile(marker, []byte(datadb.Database+"\n"), 0o640)
}

// configStamp changes when any file of the configuration changes. The store's own stamp follows only the manifest of
// the split layout, so an edit of one part file would go unnoticed.
func configStamp(path string) (string, error) {
	s, err := datastore.StampOf(path)
	if err != nil {
		return "", err
	}
	h := fnv.New64a()
	err = filepath.WalkDir(config.SplitDir(path), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(h, "%s %d %d\n", p, info.Size(), info.ModTime().UnixNano())
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return fmt.Sprintf("%s %x", s, h.Sum64()), nil
}

// reconcileDataLocked keeps this core's file equal to the rows while they are the source: a file changed outside is
// kept aside and written again from the rows, never the other way round. The caller holds cfgWriteMu.
func (j *cfgJournalRuntime) reconcileDataLocked() error {
	v := j.store.View()
	s, err := datadb.Read(v)
	if err != nil {
		return err
	}
	database := s.State == datadb.Database
	if database != j.dataIsSource || !j.dataKnown {
		if err := j.markDataSource(database); err != nil {
			return err
		}
		j.dataIsSource, j.dataKnown = database, true
		j.dataVerified = time.Time{}
		loglevel.Infof("[DATADB] the %s are the source of the configuration", map[bool]string{true: "database rows", false: "files"}[database])
	}
	datastore.Keep(j.path, database)
	if !database {
		return nil
	}
	// Now and then the files are read again and compared with the rows as a whole.
	if time.Since(j.dataVerified) >= dataVerifyEvery {
		datastore.Forget(j.path)
		j.dataCheckedRev, j.dataCheckedStamp, j.dataVerified = 0, "", time.Now()
	}
	stamp, err := configStamp(j.path)
	if err != nil {
		return err
	}
	if v.Rev() == j.dataCheckedRev && stamp == j.dataCheckedStamp {
		return nil
	}
	stale, err := rowsStale(v)
	if err != nil {
		return err
	}
	if stale {
		if j.node.Role() != dnsrepl.Leader {
			return nil
		}
		loglevel.Warnf("[DATADB] a version without the database changed the configuration; the files are the source again")
		return j.commitState(datadb.State{State: datadb.Files, Reason: "changed by a version without the database"})
	}
	// A file nobody but this daemon has touched since the last comparison needs none: applying the journal keeps it
	// equal to the rows, which are written in the same batches. Comparing costs seconds with hundreds of scopes.
	if stamp == j.dataCheckedStamp {
		if _, _, err := j.writer.Sync(); err == nil {
			if stamp, err = configStamp(j.path); err != nil {
				return err
			}
			j.dataCheckedRev, j.dataCheckedStamp = v.Rev(), stamp
			return nil
		}
	}
	doc, want, err := j.rowsDocument(v)
	if err != nil {
		return err
	}
	_, rev, _, loadErr := j.doc.Load()
	have, sumErr := j.fileSum()
	if sumErr == nil && loadErr == nil && have != want && rev < v.Rev() {
		if _, _, err := j.writer.Sync(); err == nil {
			have, sumErr = j.fileSum()
		}
	}
	if sumErr != nil || loadErr != nil || have != want {
		if err := j.restoreFromRows(doc, v.Rev(), sumErr != nil || have != want, sumErr); err != nil {
			return err
		}
	}
	if stamp, err = configStamp(j.path); err != nil {
		return err
	}
	j.dataCheckedRev, j.dataCheckedStamp = v.Rev(), stamp
	return nil
}

// replacedContent is what a restore is about to overwrite: the shared part, or the files as they are when they can no
// longer be read as a configuration.
func (j *cfgJournalRuntime) replacedContent(unreadable error) ([]byte, error) {
	if unreadable == nil {
		c, err := datastore.Load(j.path)
		if err != nil {
			return nil, err
		}
		t, err := cfgjournal.Replicated(c)
		if err != nil {
			return nil, err
		}
		return json.MarshalIndent(t, "", "  ")
	}
	files := map[string]string{}
	add := func(p string) error {
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		files[p] = string(b)
		return err
	}
	if err := add(j.path); err != nil {
		return nil, err
	}
	err := filepath.WalkDir(config.SplitDir(j.path), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return add(p)
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return json.MarshalIndent(files, "", "  ")
}

// validActor: the name goes into log lines and backup comments.
func validActor(s string) bool {
	return s != "" && len(s) <= 64 && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// pruneKept keeps the newest copies of replaced files, so something that rewrites a file over and over cannot fill
// the disk.
func pruneKept(dir string) {
	old, err := filepath.Glob(filepath.Join(dir, "overridden-config-*.json"))
	if err != nil || len(old) <= keptCopies {
		return
	}
	slices.Sort(old) // the names sort by time
	for _, p := range old[:len(old)-keptCopies] {
		if err := os.Remove(p); err != nil {
			loglevel.Warnf("[DATADB] remove %s: %v", p, err)
		}
	}
}

func (j *cfgJournalRuntime) restoreFromRows(doc any, rev uint64, differs bool, unreadable error) error {
	if differs {
		b, err := j.replacedContent(unreadable)
		if err != nil {
			return fmt.Errorf("keep the changed file: %w", err)
		}
		kept := filepath.Join(j.dataDir, "overridden-config-"+time.Now().UTC().Format("20060102-150405.000")+".json")
		if err := config.ReplaceFile(kept, b, 0o600); err != nil {
			return fmt.Errorf("keep the changed file: %w", err)
		}
		pruneKept(j.dataDir)
		loglevel.Warnf("[DATADB] %s differs from the database (changed outside?); it is written again from the database, the replaced content is kept in %s", j.path, kept)
	}
	if err := j.doc.Restore(j.ownConfig(), doc, rev); err != nil {
		return err
	}
	j.liveRev = 0
	_, err := j.refreshLocked()
	return err
}

type dataPeerRequest struct {
	Attempt string `json:"attempt,omitempty"`
	Actor   string `json:"actor,omitempty"`
}

type dataPeerAnswer struct {
	Hash  string `json:"hash,omitempty"`
	Error string `json:"error,omitempty"`
}

// verifyCopy waits for the copy of attempt, applies what arrived with it and compares it with this core's own file.
func (j *cfgJournalRuntime) verifyCopy(attempt string, apply func() error) (string, error) {
	deadline := time.Now().Add(dataVerifyWait)
	for {
		v := j.store.View()
		s, err := datadb.Read(v)
		if err != nil {
			return "", err
		}
		if s.State == datadb.Copied && s.Attempt == attempt {
			if apply != nil {
				if err := apply(); err != nil {
					return "", err
				}
				v = j.store.View()
			}
			_, rows, err := j.rowsDocument(v)
			if err != nil {
				return "", err
			}
			file, err := j.fileSum()
			if err != nil {
				return "", err
			}
			if rows != file {
				return "", errors.New("the database holds another configuration than this core's files")
			}
			return rows, nil
		}
		if time.Now().After(deadline) {
			return "", errors.New("the copy did not arrive")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (j *cfgJournalRuntime) callPeer(role, what string, req dataPeerRequest) (dataPeerAnswer, error) {
	var ans dataPeerAnswer
	addr, ok := j.addrOf(role)
	if !ok {
		return ans, errors.New("not reachable")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return ans, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), dataVerifyWait+proposeWait)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, j.scheme+"://"+addr+dataPeerPrefix+what, bytes.NewReader(body))
	if err != nil {
		return ans, err
	}
	r.Header.Set(cfgJournalTokenHeader, j.token)
	client := &http.Client{Transport: j.client.Transport}
	resp, err := client.Do(r)
	if err != nil {
		return ans, err
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&ans); err != nil {
		return ans, fmt.Errorf("answered %s", resp.Status)
	}
	if resp.StatusCode != http.StatusOK || ans.Error != "" {
		return ans, errors.New(ans.Error)
	}
	return ans, nil
}

// otherCores runs call on every other core and fails unless all configured ones succeed.
func (j *cfgJournalRuntime) otherCores(call func(role string) error) error {
	cfg := j.ownConfig()
	done := 0
	var problems []string
	for _, role := range allCoreRoles {
		if role == cfg.Role {
			continue
		}
		if _, ok := j.addrOf(role); !ok {
			continue
		}
		if err := call(role); err != nil {
			problems = append(problems, role+": "+err.Error())
			continue
		}
		done++
	}
	if len(problems) > 0 || done != len(cfg.Peers) {
		return fmt.Errorf("%d of %d other cores confirmed %s", done, len(cfg.Peers), strings.Join(problems, "; "))
	}
	return nil
}

var errNotLeader = errors.New("send this to the core that leads the configuration journal")

// migrate makes the rows the source of the configuration: a backup on every core, a copy of the document, every core
// compares the copy with its own files, then the state changes. No change can be ordered in between. Any failure
// leaves the files as the source.
func (j *cfgJournalRuntime) migrate(actor string) error {
	if !dataMigration.TryLock() {
		return errors.New("a migration is already running")
	}
	defer dataMigration.Unlock()
	if j.node.Role() != dnsrepl.Leader {
		return errNotLeader
	}
	s, err := datadb.Read(j.store.View())
	if err != nil {
		return err
	}
	if s.State == datadb.Database {
		return nil
	}
	if j.precheck != nil {
		if err := j.precheck(); err != nil {
			return err
		}
	}
	if j.takeBackup != nil {
		if err := j.takeBackup(actor); err != nil {
			return fmt.Errorf("backup on this core: %w", err)
		}
		if err := j.otherCores(func(role string) error {
			_, err := j.callPeer(role, "backup", dataPeerRequest{Actor: actor})
			return err
		}); err != nil {
			return fmt.Errorf("backup before the migration: %w", err)
		}
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	attempt := hex.EncodeToString(id[:])
	notice, began := actor == dataImportActor, time.Now()
	err = j.writer.Exclusive(func(tree any) error {
		ops, err := datadb.Changes(j.store.View(), tree)
		if err != nil {
			return err
		}
		if err := j.commitOps(ops, actor); err != nil {
			return fmt.Errorf("write the rows: %w", err)
		}
		copied := datadb.State{State: datadb.Copied, Layout: datarows.Layout, Attempt: attempt, Author: actor, Notice: notice}
		if copied.Hash, err = datadb.Sum(tree); err != nil {
			return err
		}
		if err := j.commitState(copied); err != nil {
			return fmt.Errorf("record the copy: %w", err)
		}
		mine, err := j.verifyCopy(attempt, nil)
		if err != nil {
			return fmt.Errorf("this core: %w", err)
		}
		if err := j.otherCores(func(role string) error {
			ans, err := j.callPeer(role, "verify", dataPeerRequest{Attempt: attempt})
			if err == nil && ans.Hash != mine {
				err = errors.New("holds another configuration")
			}
			return err
		}); err != nil {
			return fmt.Errorf("verification: %w", err)
		}
		copied.State = datadb.Database
		copied.Rows, copied.TookMs = j.store.View().CountOf(datarows.TypeItem), time.Since(began).Milliseconds()
		return j.commitState(copied)
	})
	if err != nil {
		if cur, rerr := datadb.Read(j.store.View()); rerr == nil && cur.State == datadb.Copied {
			if serr := j.commitState(datadb.State{State: datadb.Files, Author: actor, Reason: err.Error(), Notice: notice}); serr != nil {
				loglevel.Warnf("[DATADB] record the failed migration: %v", serr)
			}
		}
		loglevel.Warnf("[DATADB] migration by %s failed, the files stay the source: %v", actor, err)
		return err
	}
	loglevel.Infof("[DATADB] migrated by %s: the database is the source of the configuration", actor)
	j.poke()
	return nil
}

// backToFiles makes the files the source again. They are current: every change was applied to them.
func (j *cfgJournalRuntime) backToFiles(actor string) error {
	if !dataMigration.TryLock() {
		return errors.New("a migration is already running")
	}
	defer dataMigration.Unlock()
	if j.node.Role() != dnsrepl.Leader {
		return errNotLeader
	}
	err := j.writer.Exclusive(func(any) error {
		return j.commitState(datadb.State{State: datadb.Files, Author: actor, Reason: "switched back by the operator"})
	})
	if err == nil {
		loglevel.Infof("[DATADB] %s switched back: the files are the source of the configuration", actor)
		j.poke()
	}
	return err
}

func (j *cfgJournalRuntime) dataStatus() map[string]any {
	s, err := datadb.Read(j.store.View())
	out := map[string]any{"leader": j.node.Leader()}
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	out["state"] = s.State
	if s.Reason != "" {
		out["reason"] = s.Reason
	}
	if s.TimeMs != 0 {
		out["changed"] = time.UnixMilli(s.TimeMs).UTC().Format(time.RFC3339)
	}
	out["rows"] = j.store.View().CountOf(datarows.TypeItem)
	return out
}

func (j *cfgJournalRuntime) dataRoutes(mux *http.ServeMux, allow func(*http.Request) bool, authMw *auth.Middleware) {
	peer := func(run func(dataPeerRequest) (string, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !allow(r) || subtle.ConstantTimeCompare([]byte(r.Header.Get(cfgJournalTokenHeader)), []byte(j.token)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			var req dataPeerRequest
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, dataPeerAnswer{Error: "bad request"})
				return
			}
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dataVerifyWait + proposeWait))
			hash, err := run(req)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, dataPeerAnswer{Error: err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, dataPeerAnswer{Hash: hash})
		}
	}
	mux.HandleFunc("POST "+dataPeerPrefix+"verify", peer(func(req dataPeerRequest) (string, error) {
		return j.verifyCopy(req.Attempt, func() error {
			cfgWriteMu.Lock()
			defer cfgWriteMu.Unlock()
			_, err := j.syncLocked()
			return err
		})
	}))
	mux.HandleFunc("POST "+dataPeerPrefix+"backup", peer(func(req dataPeerRequest) (string, error) {
		if !validActor(req.Actor) {
			return "", errors.New("bad actor")
		}
		if j.takeBackup == nil {
			return "", errors.New("this core cannot take a backup")
		}
		return "", j.takeBackup(req.Actor)
	}))
	for what, run := range map[string]func(*dataImport) error{"import-retry": (*dataImport).retry, "import-dismiss": (*dataImport).dismiss} {
		mux.HandleFunc("POST "+dataPeerPrefix+what, peer(func(dataPeerRequest) (string, error) {
			d := dataImporter.Load()
			if d == nil {
				return "", errDataUnavailable
			}
			return "", run(d)
		}))
	}
	mux.HandleFunc("POST "+devicePeerPath, j.handleDevicePeer(allow))
	if authMw == nil {
		return
	}
	action := func(run func(string) error) http.HandlerFunc {
		return authMw.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Actor   string `json:"actor"`
				Confirm bool   `json:"confirm"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil || !req.Confirm || !validActor(req.Actor) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "send {\"actor\": ..., \"confirm\": true}"})
				return
			}
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
			if err := run(req.Actor); err != nil {
				code := http.StatusUnprocessableEntity
				if errors.Is(err, errNotLeader) {
					code = http.StatusConflict
				}
				writeJSON(w, code, map[string]any{"error": err.Error(), "data": j.dataStatus()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"data": j.dataStatus()})
		})
	}
	mux.HandleFunc("GET /api/v1/datadb", authMw.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, j.dataStatus())
	}))
	mux.HandleFunc("POST /api/v1/datadb/migrate", action(j.migrate))
	mux.HandleFunc("POST /api/v1/datadb/files", action(j.backToFiles))
}

// dataSourceBlocksRebase: taking another core's files as the base is only meaningful while the files are the source.
func (j *cfgJournalRuntime) dataSourceBlocksRebase() bool {
	s, err := datadb.Read(j.store.View())
	return err != nil || s.State == datadb.Database
}
