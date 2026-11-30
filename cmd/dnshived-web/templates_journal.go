// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/changeset"
)

// With the configuration journal on, the templates (templates, option sets, scope groups) are one shared document in
// the journal, the same on every web instance. The local file stays as a cache and as the store when the journal is
// off.

const templatesDocName = "templates"

var errTemplateConflict = errors.New("someone else changed this template meanwhile; the page shows the current state, enter the change again")

type templateShare struct {
	mu     sync.Mutex
	joined bool
	base   any
	rev    uint64

	active func() bool
	get    func() (uint64, any, error)
	post   func(author string, changes []cfgjournal.Entry) error
}

var templatesShare = &templateShare{}

func (s *TemplateStore) tree() (any, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.treeLocked()
}

func (s *TemplateStore) treeLocked() (any, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return cfgjournal.DecodeTree(raw)
}

// swapIf sets the store to tree only while the store still equals expect, in one step under the store lock, so an
// edit made after expect was read is never replaced.
func (s *TemplateStore) swapIf(expect, tree any) (bool, error) {
	n, err := parseTemplates(tree)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.treeLocked()
	if err != nil || !reflect.DeepEqual(cur, expect) {
		return false, err
	}
	s.Templates, s.OptionSets, s.ScopeGroups = n.Templates, n.OptionSets, n.ScopeGroups
	return true, nil
}

func parseTemplates(tree any) (*TemplateStore, error) {
	raw, err := json.Marshal(tree)
	if err != nil {
		return nil, err
	}
	var n TemplateStore
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

// adopt moves the store to the shared tree at rev if the store still equals expect. keep is what the store is set
// to (the shared tree plus unsent changes); nil means the shared tree itself.
func (sh *templateShare) adopt(store *TemplateStore, expect any, rev uint64, remote, keep any) bool {
	n, err := parseTemplates(remote)
	if err != nil {
		return false
	}
	base, err := n.treeLocked()
	if err != nil {
		return false
	}
	if keep == nil {
		keep = remote
	}
	if ok, err := store.swapIf(expect, keep); err != nil || !ok {
		return false
	}
	sh.base, sh.rev = base, rev
	return true
}

// rebase puts every change item by item onto remote and leaves out only the items that collide there.
func rebase(remote any, changes []cfgjournal.Entry) any {
	var order []string
	byItem := map[string][]cfgjournal.Record{}
	for _, e := range changes {
		item := itemPath(e.Path)
		if _, seen := byItem[item]; !seen {
			order = append(order, item)
		}
		byItem[item] = append(byItem[item], cfgjournal.Record{Entry: e})
	}
	out := remote
	for _, item := range order {
		cp, err := copyTree(out)
		if err != nil {
			continue
		}
		if next, err := cfgjournal.Apply(cp, byItem[item]); err == nil {
			out = next
		}
	}
	return out
}

func copyTree(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return cfgjournal.DecodeTree(raw)
}

// refresh follows the shared document. On first contact it contributes the templates only this instance has (a
// template the shared document already holds with other content is left alone and logged, never overwritten). It
// never replaces a change that is made in memory but not saved yet.
func (sh *templateShare) refresh(store *TemplateStore) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.active == nil || !sh.active() {
		sh.joined = false
		return
	}
	rev, remote, err := sh.get()
	if err != nil {
		return
	}
	if !sh.joined {
		local, err := store.tree()
		if err != nil {
			return
		}
		all, err := cfgjournal.FromChange(templatesDocName, remote, local, 0)
		if err != nil {
			return
		}
		var add []cfgjournal.Entry
		copied := map[string]bool{}
		for _, e := range all {
			item := itemPath(e.Path)
			switch {
			case e.Old == nil && item == e.Path:
				add = append(add, e)
			case !copied[item]:
				copied[item] = true
				if c, ok := localCopy(item, local, remote); ok {
					log.Printf("[TEMPLATES] %s differs from the shared copy; this instance's version is kept as %s", item, c.Path)
					add = append(add, c)
				}
			}
		}
		if len(add) > 0 {
			if err := sh.post("web", add); err != nil {
				log.Printf("[TEMPLATES] contributing local templates failed, keeping them locally and trying again: %v", err)
				return
			}
			if rev, remote, err = sh.get(); err != nil {
				return
			}
		}
		sh.joined = sh.adopt(store, local, rev, remote, nil)
		return
	}
	if rev == sh.rev {
		return
	}
	sh.adopt(store, sh.base, rev, remote, nil)
}

// save sends what changed in the store since it last matched the shared document. A refused change reloads the store
// from the shared document, keeps every unsent change that does not collide there, and returns errTemplateConflict.
func (sh *templateShare) save(store *TemplateStore, author string) error {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if !sh.joined {
		return nil
	}
	cur, err := store.tree()
	if err != nil {
		return err
	}
	changes, err := cfgjournal.FromChange(templatesDocName, sh.base, cur, 0)
	if err != nil || len(changes) == 0 {
		return err
	}
	if perr := sh.post(author, changes); perr != nil {
		if rev, remote, err := sh.get(); err == nil {
			sh.adopt(store, cur, rev, remote, rebase(remote, changes))
		}
		if errors.Is(perr, cfgjournal.ErrConflict) {
			return errTemplateConflict
		}
		return perr
	}
	sh.base = cur
	return nil
}

// templateAuthor names the logged-in user as the author of a template change.
func templateAuthor(r *http.Request) string {
	u, ok := userFromContext(r)
	if !ok || u.Name == "" {
		return "web"
	}
	name := u.Name
	for len(name) > 255 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return name
}

const templateSnapshotMaxAge = 15 * time.Second

// templateJournalActive answers journalActive cheaply: from the UI's cluster snapshot when it is fresh, else from
// this web's own core, and asks every node only when that core does not answer.
func templateJournalActive(cfg *WebConfig) bool {
	if snap, ok := cachedClusterSnapshot(templateSnapshotMaxAge); ok {
		if reportsJournal(snap.Self.Status) {
			return true
		}
		for _, p := range snap.Peers {
			if reportsJournal(p.Status) {
				return true
			}
		}
		return false
	}
	if self, ok := selfNodeConfig(cfg); ok {
		if st, err := statusFetcher(self); err == nil {
			return journalOn(st.ConfigJournal)
		}
	}
	return journalActive(nodesIncludingSelf(cfg))
}

func reportsJournal(status json.RawMessage) bool {
	var st struct {
		ConfigJournal json.RawMessage `json:"config_journal"`
	}
	if len(status) == 0 || json.Unmarshal(status, &st) != nil {
		return false
	}
	return journalOn(st.ConfigJournal)
}

// useTemplateShare connects the shared templates to the cluster nodes and follows them in the background.
func useTemplateShare(store *TemplateStore, ref *configRef) {
	sh := templatesShare
	nodes := func() []NodeConfig { return nodesIncludingSelf(ref.Load()) }
	sh.active = func() bool { return templateJournalActive(ref.Load()) }
	sh.get = func() (uint64, any, error) { return fetchSharedDoc(nodes(), templatesDocName) }
	sh.post = func(author string, changes []cfgjournal.Entry) error {
		return postSharedDocChanges(nodes(), templatesDocName, author, changes)
	}
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			sh.refresh(store)
			<-t.C
		}
	}()
}

func fetchSharedDoc(nodes []NodeConfig, name string) (uint64, any, error) {
	var last error
	for _, n := range nodes {
		var ans struct {
			Rev  uint64          `json:"rev"`
			Tree json.RawMessage `json:"tree"`
		}
		status, err := doGet(httpClient, n, "/api/v1/journal/docs/"+name, &ans)
		if err != nil || status != http.StatusOK {
			last = fmt.Errorf("%s: status %d: %v", n.Name, status, err)
			continue
		}
		tree, err := cfgjournal.DecodeTree(ans.Tree)
		if err != nil {
			return 0, nil, err
		}
		return ans.Rev, tree, nil
	}
	return 0, nil, fmt.Errorf("no node answered: %v", last)
}

func postSharedDocChanges(nodes []NodeConfig, name, author string, changes []cfgjournal.Entry) error {
	body, err := json.Marshal(map[string]any{"author": author, "changes": changes})
	if err != nil {
		return err
	}
	var last error
	for _, n := range nodes {
		status, resp, err := postNodeJSON(n, "/api/v1/journal/docs/"+name+"/changes", body)
		if err != nil {
			last = err
			continue
		}
		switch status {
		case http.StatusOK:
			return nil
		case http.StatusConflict:
			return fmt.Errorf("%w: %s", cfgjournal.ErrConflict, bytes.TrimSpace(resp))
		}
		// A refusal for a reason of this core's own (it is leaving, its journal is stopped): ask the next one.
		last = fmt.Errorf("%s: status %d: %s", n.Name, status, bytes.TrimSpace(resp))
	}
	return fmt.Errorf("no core took the change: %v", last)
}

// itemPath is the path of the template, option set or scope group a change lies in ("templates/[cams]/body" ->
// "templates/[cams]").
func itemPath(p string) string {
	segs := strings.SplitN(p, "/", 3)
	if len(segs) >= 2 && strings.HasPrefix(segs[1], "[") {
		return segs[0] + "/" + segs[1]
	}
	return p
}

// localCopy turns this instance's version of a differing shared item into a new item with its own id, so neither
// version is lost when instances that kept templates apart join the shared document.
func localCopy(path string, local, remote any) (cfgjournal.Entry, bool) {
	v, ok := changeset.Get(local, path)
	if !ok {
		return cfgjournal.Entry{}, false
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return cfgjournal.Entry{}, false
	}
	var item map[string]any
	if json.Unmarshal(raw, &item) != nil {
		return cfgjournal.Entry{}, false
	}
	id, _ := item["id"].(string)
	parent := path[:strings.LastIndex(path, "/")]
	for n := 1; n < 1000; n++ {
		cand := fmt.Sprintf("%s-local-%d", id, n)
		path := parent + "/[" + cand + "]"
		if _, taken := changeset.Get(remote, path); taken {
			continue
		}
		item["id"] = cand
		if name, _ := item["name"].(string); name != "" {
			item["name"] = name + " (local copy)"
		}
		raw, err := json.Marshal(item)
		if err != nil {
			return cfgjournal.Entry{}, false
		}
		return cfgjournal.Entry{Doc: templatesDocName, Path: path, New: raw}, true
	}
	return cfgjournal.Entry{}, false
}
