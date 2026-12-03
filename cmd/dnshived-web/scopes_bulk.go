// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"dnshived/internal/backupcrypt"
	"dnshived/internal/config"
)

// bulkScopes applies one action to the named scopes. It returns a new map, the names that changed and, with a
// reason, the names it left alone. The input is not modified.
func bulkScopes(scopes map[string]config.ScopeConfig, names []string, action string, cores []string, now int64) (map[string]config.ScopeConfig, []string, []string, error) {
	target, move := strings.CutPrefix(action, "move:")
	switch {
	case move:
		if !slices.Contains(cores, target) {
			return nil, nil, nil, fmt.Errorf("%q is not a configured core of this cluster", target)
		}
	case action != "enable" && action != "disable" && action != "rebalance" && action != "delete":
		return nil, nil, nil, errors.New("unknown action")
	}
	out := maps.Clone(scopes)
	var changed, skipped []string
	for _, name := range sortedUnique(names) {
		sc, ok := out[name]
		if !ok {
			skipped = append(skipped, name+": no longer there")
			continue
		}
		switch {
		case action == "delete":
			delete(out, name)
			changed = append(changed, name)
			continue
		case action == "enable" || action == "disable":
			off := action == "disable"
			if sc.DNSMasqDisabled == off {
				skipped = append(skipped, name+": already "+action+"d")
				continue
			}
			sc.DNSMasqDisabled, sc.ProbeDisabled = off, off
		case action == "rebalance":
			if sc.PreferredWorker == "" {
				skipped = append(skipped, name+": no preferred core")
				continue
			}
			sc.RebalanceApprovedAt = now
		case move:
			sc.PreferredWorker, sc.RebalanceApprovedAt = target, now
		}
		out[name] = sc
		changed = append(changed, name)
	}
	return out, changed, skipped, nil
}

func sortedUnique(names []string) []string {
	out := slices.Clone(names)
	slices.Sort(out)
	return slices.Compact(out)
}

// bulkResult is what a bulk action leaves for the list page: what it skipped and, after a delete, the file with
// the deleted scopes.
type bulkResult struct {
	user    string
	made    time.Time
	Done    string
	Skipped []string
	File    []byte
	Name    string
}

const (
	bulkResultTTL = time.Hour
	bulkResultMax = 20
)

type bulkResultStore struct {
	mu    sync.Mutex
	items map[string]bulkResult
}

var bulkResults = &bulkResultStore{items: map[string]bulkResult{}}

func (s *bulkResultStore) put(r bulkResult) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	oldest := ""
	for k, v := range s.items {
		if time.Since(v.made) > bulkResultTTL {
			delete(s.items, k)
		} else if oldest == "" || v.made.Before(s.items[oldest].made) {
			oldest = k
		}
	}
	if len(s.items) >= bulkResultMax && oldest != "" {
		delete(s.items, oldest)
	}
	r.made = time.Now()
	s.items[id] = r
	return id, nil
}

func (s *bulkResultStore) get(id, user string) (bulkResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.items[id]
	if !ok || r.user != user || time.Since(r.made) > bulkResultTTL {
		return bulkResult{}, false
	}
	return r, true
}

// deletedScopesFile is an import file holding only the removed scopes, encrypted like a backup.
func deletedScopesFile(c config.Cluster, names []string, password string) ([]byte, error) {
	out := config.Cluster{SchemaVersion: c.SchemaVersion, ClusterID: c.ClusterID, Scopes: map[string]config.ScopeConfig{}}
	for _, n := range names {
		out.Scopes[n] = c.Scopes[n]
	}
	plain, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	if _, err := zw.Write(plain); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return backupcrypt.Encrypt(password, zipped.Bytes())
}

func handleScopesBulk(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		action, names := r.PostForm.Get("action"), r.PostForm["name"]
		if len(names) == 0 {
			http.Error(w, "no scope is selected", http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		nodes := nodesIncludingSelf(cfg)
		c, _, _, err := currentEditableConfig(nodes)
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		var cores []string
		for _, n := range nodes {
			if isCoreRole(n.Name) {
				cores = append(cores, n.Name)
			}
		}
		next, changed, skipped, err := bulkScopes(c.Scopes, names, action, cores, time.Now().Unix())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		user, _ := userFromContext(r)
		res := bulkResult{user: user.Name, Skipped: skipped}
		if len(changed) == 0 {
			res.Done = "Nothing to change"
			redirectWithBulkResult(w, r, res)
			return
		}
		res.Done = fmt.Sprintf("%s: %d scope(s) staged", action, len(changed))
		if action == "delete" {
			if c.BackupPassword == "" {
				http.Error(w, "no backup password is set: set one on the Backup page first, a delete of several scopes always takes a backup", http.StatusConflict)
				return
			}
			file, err := deletedScopesFile(c, changed, c.BackupPassword)
			if err != nil {
				http.Error(w, "could not write the file of the deleted scopes: "+err.Error(), http.StatusInternalServerError)
				return
			}
			made, failed := createBackups(nodes, c.BackupReplicateToPeers, func(n NodeConfig) error {
				return createBackupOnNode(n, c.BackupPassword, fmt.Sprintf("before deleting %d scopes", len(changed)))
			})
			if made == 0 {
				http.Error(w, "no backup could be made, nothing was deleted: "+strings.Join(failed, "; "), http.StatusBadGateway)
				return
			}
			for _, f := range failed {
				res.Skipped = append(res.Skipped, "backup not made on "+f)
			}
			res.File, res.Name = file, "deleted-scopes-"+time.Now().UTC().Format("20060102-150405")+".backup"
		}
		id, err := bulkResults.put(res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		payload := clusterPushPayloadFrom(c)
		payload.Scopes = next
		pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes?bulk="+id, "back to scopes")
	}
}

func redirectWithBulkResult(w http.ResponseWriter, r *http.Request, res bulkResult) {
	id, err := bulkResults.put(res)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/scopes?bulk="+id, http.StatusSeeOther)
}

func handleScopesBulkDownload() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, _ := userFromContext(r)
		res, ok := bulkResults.get(r.PathValue("id"), user.Name)
		if !ok || len(res.File) == 0 {
			http.Error(w, "this file is no longer kept; the backup made before the delete is on the Backup page", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+res.Name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(res.File) // the client went away; nothing to report to
	}
}
