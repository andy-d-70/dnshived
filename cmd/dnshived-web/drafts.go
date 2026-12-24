// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/repldoc"
)

// A DNS draft is one record edit that is not staged yet. The drafts are kept by every web instance and merged entry
// by entry: an entry is never changed, it only goes from open to staged or discarded, so two instances cannot
// overwrite each other's work.

const (
	draftAdd    = "add"
	draftEdit   = "edit"
	draftDelete = "delete"

	draftStaged    = "staged"
	draftDiscarded = "discarded"

	maxOpenDrafts   = 2000
	maxEndedDrafts  = 5000
	maxDraftLine    = 8192
	endedDraftsKept = 30 * 24 * time.Hour
	maxDraftsBytes  = maxReplicatedDocBytes
)

type dnsDraft struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	Op     string `json:"op"`
	Old    string `json:"old,omitempty"`
	New    string `json:"new,omitempty"`
	Author string `json:"author"`
	At     int64  `json:"at"`

	State   string `json:"state,omitempty"`
	Ended   int64  `json:"ended,omitempty"`
	EndedBy string `json:"ended_by,omitempty"`
}

func (d dnsDraft) valid() bool {
	if d.ID == "" || len(d.ID) > 64 || d.Domain == "" || len(d.Domain) > 255 || len(d.Author) > 255 ||
		len(d.Old) > maxDraftLine || len(d.New) > maxDraftLine {
		return false
	}
	if d.State != "" && d.State != draftStaged && d.State != draftDiscarded {
		return false
	}
	switch d.Op {
	case draftAdd:
		return d.New != ""
	case draftEdit:
		return d.Old != "" && d.New != ""
	case draftDelete:
		return d.Old != ""
	}
	return false
}

type draftsDoc struct {
	Drafts []dnsDraft `json:"drafts"`
}

type draftStore struct {
	path string

	mu    sync.Mutex
	items map[string]dnsDraft
	// hash is the checksum of the saved list, compared before a whole list is sent.
	hash string
	// broken holds why the file could not be read; nothing is written over it.
	broken error
}

// dnsDrafts is this instance's store; nil only in tests that do not set it.
var dnsDrafts *draftStore

var errDraftsUnavailable = errors.New("the draft list is not available")

func openDraftStore(path string) *draftStore {
	s := &draftStore{path: path, items: map[string]dnsDraft{}}
	if out, err := encodeDrafts(s.items); err == nil {
		s.hash = repldoc.BodyHash(out)
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s
	}
	var doc draftsDoc
	if err == nil {
		err = json.Unmarshal(data, &doc)
	}
	if err != nil {
		s.broken = fmt.Errorf("read %s: %w", path, err)
		return s
	}
	for _, d := range doc.Drafts {
		s.items[d.ID] = d
	}
	if out, err := encodeDrafts(s.items); err == nil {
		s.hash = repldoc.BodyHash(out)
	}
	return s
}

func (s *draftStore) checksum() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hash
}

func sortDrafts(list []dnsDraft) {
	slices.SortFunc(list, func(a, b dnsDraft) int {
		return cmp.Or(cmp.Compare(a.At, b.At), strings.Compare(a.ID, b.ID))
	})
}

// open lists the drafts that are neither staged nor discarded, oldest first.
func (s *draftStore) open() []dnsDraft {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []dnsDraft
	for _, d := range s.items {
		if d.State == "" {
			out = append(out, d)
		}
	}
	sortDrafts(out)
	return out
}

// marshal is the whole list, as saved and as sent to a sibling.
func (s *draftStore) marshal() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return nil, s.broken
	}
	return encodeDrafts(s.items)
}

func encodeDrafts(items map[string]dnsDraft) ([]byte, error) {
	list := slices.Collect(maps.Values(items))
	sortDrafts(list)
	return json.Marshal(draftsDoc{Drafts: list})
}

// update applies change to a copy of the list and makes it live only once it is on disk.
func (s *draftStore) update(change func(items map[string]dnsDraft) (changed bool, err error)) error {
	if s == nil {
		return errDraftsUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	next := maps.Clone(s.items)
	changed, err := change(next)
	if err != nil || !changed {
		return err
	}
	pruneDrafts(next, time.Now())
	data, err := encodeDrafts(next)
	if err != nil {
		return fmt.Errorf("encode drafts: %w", err)
	}
	if len(data) > maxDraftsBytes {
		return errors.New("the draft list is full: stage or discard drafts first")
	}
	if err := writeFileAtomic(s.path, data, 0o640); err != nil {
		return fmt.Errorf("save drafts: %w", err)
	}
	s.items, s.hash = next, repldoc.BodyHash(data)
	return nil
}

// expire drops ended entries past the retention without waiting for the next edit: an instance that kept one
// another has dropped would differ from it, and send the whole list, until then.
func (s *draftStore) expire() error {
	if s == nil {
		return nil
	}
	limit := time.Now().Add(-endedDraftsKept).UnixMilli()
	due := false
	s.mu.Lock()
	for _, d := range s.items {
		if d.State != "" && d.Ended < limit {
			due = true
			break
		}
	}
	s.mu.Unlock()
	if !due {
		return nil
	}
	return s.update(func(map[string]dnsDraft) (bool, error) { return true, nil })
}

// pruneDrafts drops ended entries past the retention, and the oldest ones beyond the count limit.
func pruneDrafts(items map[string]dnsDraft, now time.Time) {
	limit := now.Add(-endedDraftsKept).UnixMilli()
	var ended []dnsDraft
	for id, d := range items {
		switch {
		case d.State == "":
		case d.Ended < limit:
			delete(items, id)
		default:
			ended = append(ended, d)
		}
	}
	if len(ended) <= maxEndedDrafts {
		return
	}
	slices.SortFunc(ended, func(a, b dnsDraft) int { return cmp.Or(cmp.Compare(a.Ended, b.Ended), strings.Compare(a.ID, b.ID)) })
	for _, d := range ended[:len(ended)-maxEndedDrafts] {
		delete(items, d.ID)
	}
}

func (s *draftStore) add(d dnsDraft) error {
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Errorf("draft id: %w", err)
	}
	d.ID, d.At = hex.EncodeToString(id[:]), time.Now().UnixMilli()
	if !d.valid() {
		return errors.New("the record is too long or incomplete")
	}
	return s.update(func(items map[string]dnsDraft) (bool, error) {
		open := 0
		for _, o := range items {
			if o.State == "" {
				open++
			}
		}
		if open >= maxOpenDrafts {
			return false, fmt.Errorf("there are %d unstaged edits already: stage or discard some first", open)
		}
		items[d.ID] = d
		return true, nil
	})
}

// end marks open drafts as staged or discarded; they stay in the file for the retention.
func (s *draftStore) end(ids []string, state, by string) error {
	return s.update(func(items map[string]dnsDraft) (bool, error) {
		changed := false
		for _, id := range ids {
			if d, ok := items[id]; ok && d.State == "" {
				d.State, d.Ended, d.EndedBy = state, time.Now().UnixMilli(), by
				items[id] = d
				changed = true
			}
		}
		return changed, nil
	})
}

// merge takes a sibling's list: unknown entries are added, and an ended entry wins over an open one.
func (s *draftStore) merge(raw []byte) error {
	var doc draftsDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return invalidDocError{"parse drafts document: " + err.Error()}
	}
	for _, d := range doc.Drafts {
		if !d.valid() {
			return invalidDocError{"drafts document holds an invalid entry"}
		}
	}
	return s.update(func(items map[string]dnsDraft) (bool, error) {
		changed := false
		for _, d := range doc.Drafts {
			have, ok := items[d.ID]
			switch {
			case !ok:
				// An entry pruned here may come back from a sibling; it is pruned again on the way in.
				if d.State != "" && d.Ended < time.Now().Add(-endedDraftsKept).UnixMilli() {
					continue
				}
				items[d.ID] = d
			case d.State == draftStaged && have.State != draftStaged, d.State == draftDiscarded && have.State == "":
				have.State, have.Ended, have.EndedBy = d.State, d.Ended, d.EndedBy
				items[d.ID] = have
			default:
				continue
			}
			changed = true
		}
		return changed, nil
	})
}

var errRecordMoved = errors.New("the record changed in the meantime")

// draftIndex is one domain's records with a lookup by name, so that applying many drafts does not scan the whole
// domain for each. It works on its own copy.
type draftIndex struct {
	list  []config.LocalDomainHost
	gone  []bool
	names map[string][]int
}

func recordName(host string) string { return strings.ToLower(domHostLabel(host)) }

func newDraftIndex(records []config.LocalDomainHost) *draftIndex {
	x := &draftIndex{list: slices.Clone(records), gone: make([]bool, len(records)), names: make(map[string][]int, len(records))}
	for i, r := range records {
		k := recordName(r.Host)
		x.names[k] = append(x.names[k], i)
	}
	return x
}

// find is the position of the record written as line, or -1.
func (x *draftIndex) find(line string) int {
	line = strings.TrimSpace(line)
	_, rest, _ := strings.Cut(line, "|")
	name, _, _ := strings.Cut(rest, "|")
	for _, i := range x.names[recordName(name)] {
		if x.list[i].Host == name && formatDomainHostLine(x.list[i]) == line {
			return i
		}
	}
	return -1
}

// named are the records of one name.
func (x *draftIndex) named(host string) []config.LocalDomainHost {
	var out []config.LocalDomainHost
	for _, i := range x.names[recordName(host)] {
		out = append(out, x.list[i])
	}
	return out
}

// check is precheckRecord against the records of h's name, the only ones it can clash with.
func (x *draftIndex) check(h config.LocalDomainHost, replaced int) error {
	skip := -1
	at := x.names[recordName(h.Host)]
	if replaced >= 0 {
		skip = slices.Index(at, replaced)
	}
	return precheckRecord(x.named(h.Host), h, skip)
}

func (x *draftIndex) add(h config.LocalDomainHost) {
	k := recordName(h.Host)
	x.names[k] = append(x.names[k], len(x.list))
	x.list, x.gone = append(x.list, h), append(x.gone, false)
}

func (x *draftIndex) unindex(i int) {
	k := recordName(x.list[i].Host)
	x.names[k] = slices.DeleteFunc(x.names[k], func(j int) bool { return j == i })
}

func (x *draftIndex) records() []config.LocalDomainHost {
	out := x.list[:0:0]
	for i, r := range x.list {
		if !x.gone[i] {
			out = append(out, r)
		}
	}
	return out
}

// apply applies d. A result that is there already counts as applied, so staging can be repeated.
func (x *draftIndex) apply(d dnsDraft) error {
	if d.Op == draftDelete {
		if i := x.find(d.Old); i >= 0 {
			x.unindex(i)
			x.gone[i] = true
		}
		return nil
	}
	i := -1
	if d.Op == draftEdit {
		if i = x.find(d.Old); i < 0 {
			if x.find(d.New) >= 0 {
				return nil
			}
			return errRecordMoved
		}
	} else if x.find(d.New) >= 0 {
		return nil
	}
	h, err := parseDomainHostLine(d.New)
	if err != nil {
		return err
	}
	if err := x.check(h, i); err != nil {
		return err
	}
	switch {
	case i < 0:
		x.add(h)
	case recordName(x.list[i].Host) == recordName(h.Host):
		x.list[i] = h
	default:
		x.unindex(i)
		x.list[i] = h
		x.names[recordName(h.Host)] = append(x.names[recordName(h.Host)], i)
	}
	return nil
}

type draftResult struct {
	Domains []config.LocalDomain
	Applied []string
	Refused map[string]error
}

// applyDrafts applies the drafts in order to a copy of domains and carries changed domains over to their links.
func applyDrafts(domains []config.LocalDomain, drafts []dnsDraft) draftResult {
	res := draftResult{Domains: slices.Clone(domains), Refused: map[string]error{}}
	at := make(map[string]int, len(domains))
	for i, d := range domains {
		at[d.Name] = i
	}
	indexes := map[string]*draftIndex{}
	touched := map[string]bool{}
	for _, d := range drafts {
		i, ok := at[d.Domain]
		switch {
		case !ok:
			res.Refused[d.ID] = errors.New("the domain does not exist any more")
			continue
		case res.Domains[i].ForkedFrom != "":
			res.Refused[d.ID] = errors.New("the domain is a link now; edit the original")
			continue
		}
		x := indexes[d.Domain]
		if x == nil {
			x = newDraftIndex(res.Domains[i].Records)
			indexes[d.Domain] = x
		}
		if err := x.apply(d); err != nil {
			res.Refused[d.ID] = err
			continue
		}
		res.Applied = append(res.Applied, d.ID)
		touched[d.Domain] = true
	}
	for _, name := range slices.Sorted(maps.Keys(touched)) {
		res.Domains[at[name]].Records = indexes[name].records()
		res.Domains = config.PropagateForkedDomains(res.Domains, name)
	}
	return res
}

func draftsBy(drafts []dnsDraft, author string) (own, others []dnsDraft) {
	for _, d := range drafts {
		if d.Author == author {
			own = append(own, d)
		} else {
			others = append(others, d)
		}
	}
	return own, others
}

// draftNames is every full name an open draft would add, with who drafted it.
func draftNames(domain string) map[string]string {
	out := map[string]string{}
	for _, d := range dnsDrafts.open() {
		if d.New == "" {
			continue
		}
		h, err := parseDomainHostLine(d.New)
		if err != nil {
			continue
		}
		name := fullName(domRowFQDN(domHostLabel(h.Host), d.Domain, false), domain)
		if out[name] == "" {
			out[name] = "an unstaged DNS edit of " + d.Author
		}
	}
	return out
}
