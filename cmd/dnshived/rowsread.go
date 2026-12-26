// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/datadb"
	"dnshived/internal/loglevel"
)

// Shared documents are read from their rows only while the database is the source and they hold every change. The
// first read of each in a process is compared with the file; until they agree, and whenever rows cannot be read, the
// file answers.

var errRowsDiffer = errors.New("the database and the file differ")

func (j *cfgJournalRuntime) prove(name string) {
	if j.rowsProven == nil {
		j.rowsProven = map[string]bool{}
	}
	j.rowsProven[name] = true
}

// readDocLocked is a shared document as this core holds it, with the revision of its file.
func (j *cfgJournalRuntime) readDocLocked(name string, d *cfgjournal.Document) (tree any, rev uint64, err error) {
	tree, rev, _, err = d.Load()
	if err != nil {
		return nil, 0, err
	}
	if _, ok := docRowTypes[name]; !ok {
		return tree, rev, nil // kept in the journal only
	}
	v := j.store.View()
	s, serr := datadb.Read(v)
	if serr != nil || s.State != datadb.Database {
		return tree, rev, nil
	}
	stale, serr := j.staleDocRows(v)
	if serr != nil || stale[name] {
		delete(j.rowsProven, name)
		return tree, rev, nil
	}
	rows, rerr := datadb.DocDocument(v, docRowTypes[name])
	if rerr == nil && !j.rowsProven[name] {
		var a, b string
		if a, rerr = datadb.Sum(tree); rerr == nil {
			if b, rerr = datadb.Sum(rows); rerr == nil && a != b {
				rerr = errRowsDiffer
			}
		}
	}
	if rerr != nil {
		loglevel.WarnOnChange("rows-"+name, rerr.Error(), "[DATADB] %s is read from the file: %v", name, rerr)
		return tree, rev, nil
	}
	j.prove(name)
	return rows, rev, nil
}
