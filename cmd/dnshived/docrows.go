// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/datadb"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/dnsstore"
)

const (
	inlineRowBytes = 1 << 20
	inlineRowOps   = 2000
)

var docRowTypes = map[string]uint8{
	cfgjournal.PendingDoc: datadb.TypePendingDoc,
	templatesDoc:          datadb.TypeTemplatesDoc,
	platformRolesDoc:      datadb.TypeRolesDoc,
	secretIndexDoc:        datadb.TypeSecretsDoc,
}

// docRowOps belongs to the batch of every change of a shared document while the rows are the source.
func (j *cfgJournalRuntime) docRowOps(name string, tree any) ([]dnsstore.Op, error) {
	v := j.store.View()
	s, err := datadb.Read(v)
	if err != nil || s.State != datadb.Database {
		return nil, err
	}
	return datadb.DocChanges(v, docRowTypes[name], tree)
}

// inlineDocRows are the rows that travel in the batch of the change itself. Large ones are left to the fill, which
// splits them: in one batch with the change they could push it over the store's limit and refuse it.
func (j *cfgJournalRuntime) inlineDocRows(name string, tree any) ([]dnsstore.Op, error) {
	ops, err := j.docRowOps(name, tree)
	size := 0
	for _, op := range ops {
		size += len(op.Body)
	}
	if err != nil || size > inlineRowBytes || len(ops) > inlineRowOps {
		return nil, err
	}
	return ops, nil
}

// staleDocRows names the documents whose rows are missing or lack a change. The answer is kept until the store moves.
func (j *cfgJournalRuntime) staleDocRows(v *dnsstore.View) (map[string]bool, error) {
	head := v.Rev()
	if j.docStale != nil && head == j.docStaleRev {
		return j.docStale, nil
	}
	stale := map[string]bool{}
	since := map[string]uint64{}
	oldest := head
	for name, typ := range docRowTypes {
		mark := datadb.DocMarkRev(v, typ)
		if mark == 0 {
			stale[name] = true
			continue
		}
		since[name] = max(mark, j.docCurrent[name])
		oldest = min(oldest, since[name])
	}
	recs, err := cfgjournal.Since(v, oldest)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if from, ok := since[r.Doc]; ok && r.Rev > from {
			stale[r.Doc] = true
		}
	}
	if j.docCurrent == nil {
		j.docCurrent = map[string]uint64{}
	}
	for name := range since {
		if !stale[name] {
			j.docCurrent[name] = head
		}
	}
	j.docStale, j.docStaleRev = stale, head
	return stale, nil
}

// fillDocRowsLocked writes the rows of every shared document that has none yet, or that a version without them has
// changed since. No document is ever written from them.
func (j *cfgJournalRuntime) fillDocRowsLocked() error {
	v := j.store.View()
	s, err := datadb.Read(v)
	if err != nil || s.State != datadb.Database || j.node.Role() != dnsrepl.Leader {
		return err
	}
	stale, err := j.staleDocRows(v)
	if err != nil {
		return err
	}
	for _, d := range j.docs() {
		if !stale[d.name] {
			continue
		}
		if err := d.w.Exclusive(func(tree any) error {
			ops, err := j.docRowOps(d.name, tree)
			if err != nil {
				return err
			}
			return j.commitOps(ops, "database")
		}); err != nil {
			return fmt.Errorf("%s: %w", d.name, err)
		}
	}
	return nil
}
