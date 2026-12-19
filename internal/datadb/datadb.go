// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package datadb is the configuration kept as rows in a replicated store: one row per item and one state row that says
// whether the rows or the files are the source.
package datadb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"dnshived/internal/datarows"
	"dnshived/internal/dnsstore"
)

// TypeState is the row type of the state row.
const TypeState uint8 = 17

const (
	// Files: the cores' files are the source. The zero state.
	Files = "files"
	// Copied: the rows hold a copy that every core has yet to confirm. The files are still the source.
	Copied = "copied"
	// Database: the rows are the source and the files are written from them.
	Database = "database"

	batchBytes = 8 << 20
	batchOps   = 20000
)

// Row types of the other shared documents, one per document, and of the mark that says up to which change the rows
// of a document are current.
const (
	TypePendingDoc   uint8 = 21
	TypeTemplatesDoc uint8 = 22
	TypeRolesDoc     uint8 = 23
	TypeSecretsDoc   uint8 = 24
	typeDocMark      uint8 = 25

	docDepth = 2
)

var ErrState = errors.New("datadb: state row")

var stateID = dnsstore.ID{'d', 'a', 't', 'a', '-', 's', 't', 'a', 't', 'e'}

// State is the state row.
type State struct {
	State   string `json:"state"`
	Layout  int    `json:"layout,omitempty"`
	Attempt string `json:"attempt,omitempty"`
	Hash    string `json:"hash,omitempty"`
	TimeMs  int64  `json:"time_ms,omitempty"`
	Author  string `json:"author,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// Notice is set on a move made by the upgrade until someone dismisses it; Rows and TookMs describe the move.
	Notice bool  `json:"notice,omitempty"`
	Rows   int   `json:"rows,omitempty"`
	TookMs int64 `json:"took_ms,omitempty"`
}

// Read returns the state; a store without a state row is in Files. A state this version does not know, or rows of a
// newer layout, are an error: nothing may guess which side is the source.
func Read(v *dnsstore.View) (State, error) {
	body, _, ok := v.Get(TypeState, stateID)
	if !ok {
		return State{State: Files}, nil
	}
	var s State
	if err := json.Unmarshal(body, &s); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrState, err)
	}
	switch {
	case s.State != Files && s.State != Copied && s.State != Database:
		return State{}, fmt.Errorf("%w: unknown state %q", ErrState, s.State)
	case s.State != Files && s.Layout != datarows.Layout:
		return State{}, fmt.Errorf("%w: layout %d, this version reads %d", ErrState, s.Layout, datarows.Layout)
	}
	return s, nil
}

// StateRev is the revision at which the state row was last written, 0 without one.
func StateRev(v *dnsstore.View) uint64 {
	_, rev, ok := v.Get(TypeState, stateID)
	if !ok {
		return 0
	}
	return rev
}

// StateOp writes s.
func StateOp(s State) (dnsstore.Op, error) {
	body, err := json.Marshal(s)
	if err != nil {
		return dnsstore.Op{}, err
	}
	return dnsstore.Op{Kind: dnsstore.OpPut, Type: TypeState, ID: stateID, Body: body}, nil
}

// Changes returns the operations that make the item rows of v hold exactly doc.
func Changes(v *dnsstore.View, doc any) ([]dnsstore.Op, error) {
	rows, err := datarows.Split(doc)
	if err != nil {
		return nil, err
	}
	return changes(v, datarows.TypeItem, rows)
}

// DocChanges returns the operations that make the rows of type typ hold exactly doc, and marks them current. The
// mark is last: a change split into batches is not marked before all of it is written.
func DocChanges(v *dnsstore.View, typ uint8, doc any) ([]dnsstore.Op, error) {
	rows, err := datarows.SplitMaps(doc, docDepth)
	if err != nil {
		return nil, err
	}
	ops, err := changes(v, typ, rows)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]int64{"time_ms": time.Now().UnixMilli()})
	if err != nil {
		return nil, err
	}
	return append(ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: typeDocMark, ID: dnsstore.ID{typ}, Body: body}), nil
}

// DocMarkRev is the revision at which the rows of type typ were last marked current, 0 if never.
func DocMarkRev(v *dnsstore.View, typ uint8) uint64 {
	_, rev, ok := v.Get(typeDocMark, dnsstore.ID{typ})
	if !ok {
		return 0
	}
	return rev
}

func changes(v *dnsstore.View, typ uint8, rows []datarows.Row) ([]dnsstore.Op, error) {
	want := make(map[dnsstore.ID]bool, len(rows))
	var ops []dnsstore.Op
	for _, r := range rows {
		if want[r.ID] {
			return nil, fmt.Errorf("%w: two items share a row", datarows.ErrRows)
		}
		want[r.ID] = true
		if have, _, ok := v.Get(typ, r.ID); !ok || !bytes.Equal(have, r.Body) {
			ops = append(ops, dnsstore.Op{Kind: dnsstore.OpPut, Type: typ, ID: r.ID, Body: r.Body})
		}
	}
	v.Range(typ, func(id dnsstore.ID, _ uint64, _ []byte) bool {
		if !want[id] {
			ops = append(ops, dnsstore.Op{Kind: dnsstore.OpDel, Type: typ, ID: id})
		}
		return true
	})
	return ops, nil
}

// Batches splits ops into batches the store accepts.
func Batches(ops []dnsstore.Op) [][]dnsstore.Op {
	var out [][]dnsstore.Op
	start, size := 0, 0
	for i := range ops {
		size += len(ops[i].Body)
		if size >= batchBytes || i-start+1 >= batchOps {
			out = append(out, ops[start:i+1])
			start, size = i+1, 0
		}
	}
	if start < len(ops) {
		out = append(out, ops[start:])
	}
	return out
}

// Document assembles the document from the item rows of v.
func Document(v *dnsstore.View) (any, error) { return DocDocument(v, datarows.TypeItem) }

// DocDocument assembles the document from the rows of type typ.
func DocDocument(v *dnsstore.View, typ uint8) (any, error) {
	var rows []datarows.Row
	v.Range(typ, func(id dnsstore.ID, _ uint64, body []byte) bool {
		rows = append(rows, datarows.Row{ID: id, Body: body})
		return true
	})
	return datarows.Assemble(rows)
}

// Sum is the hash two documents are compared by.
func Sum(doc any) (string, error) {
	b, err := datarows.Canonical(doc)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}
