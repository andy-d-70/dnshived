// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/cfgjournal"
	"dnshived/internal/datadb"
)

// saveTemplates adds one template through the journal, on top of what is there.
func (d *dataCluster) saveTemplates(id string) {
	d.t.Helper()
	j := d.leader.j
	var before any
	if err := j.templatesWriter.Exclusive(func(tree any) error { before = tree; return nil }); err != nil {
		d.t.Fatal(err)
	}
	raw, err := json.Marshal(before)
	if err != nil {
		d.t.Fatal(err)
	}
	var after map[string]any
	if err := json.Unmarshal(raw, &after); err != nil {
		d.t.Fatal(err)
	}
	list, _ := after["templates"].([]any)
	after["templates"] = append(list, map[string]any{"id": id, "name": id, "kind": "dns", "body": "A"})
	changes, err := cfgjournal.FromChange(templatesDoc, before, after, 0)
	if err != nil {
		d.t.Fatal(err)
	}
	body, err := json.Marshal(docChangeRequest{Author: "ann", Changes: changes})
	if err != nil {
		d.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/journal/docs/templates/changes", bytes.NewReader(body))
	req.SetPathValue("name", templatesDoc)
	rec := httptest.NewRecorder()
	j.handleDocChange(rec, req)
	if rec.Code != http.StatusOK {
		d.t.Fatalf("template change: %d %s", rec.Code, rec.Body)
	}
}

func (d *dataCluster) docRowsEqualDocuments() {
	d.t.Helper()
	v := d.leader.j.store.View()
	for _, doc := range d.leader.j.docs() {
		typ, ok := docRowTypes[doc.name]
		if !ok {
			continue
		}
		var want string
		if err := doc.w.Exclusive(func(tree any) (err error) { want, err = datadb.Sum(tree); return err }); err != nil {
			d.t.Fatal(err)
		}
		rows, err := datadb.DocDocument(v, typ)
		if err != nil {
			d.t.Fatalf("%s: %v", doc.name, err)
		}
		if got, err := datadb.Sum(rows); err != nil || got != want {
			d.t.Fatalf("%s: rows differ from the document: %v", doc.name, err)
		}
	}
}

func (d *dataCluster) fillDocRows() {
	d.t.Helper()
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	if err := d.leader.j.fillDocRowsLocked(); err != nil {
		d.t.Fatal(err)
	}
}

func TestDocRows_FilledOnADatabaseClusterAndRefreshedAfterAWriteWithoutThem(t *testing.T) {
	d := newDataCluster(t)
	d.settle(datadb.Files)
	d.fillDocRows()
	if datadb.DocMarkRev(d.leader.j.store.View(), datadb.TypeTemplatesDoc) != 0 {
		t.Fatal("no rows while the files are the source")
	}
	if err := d.leader.j.migrate("ann"); err != nil {
		t.Fatal(err)
	}
	d.settle(datadb.Database)
	d.fillDocRows()
	d.docRowsEqualDocuments()

	// A version without these rows: the same change with no extra operations.
	w := d.leader.j.templatesWriter
	extra := w.Extra
	w.Extra = nil
	d.saveTemplates("first")
	w.Extra = extra
	d.fillDocRows()
	d.docRowsEqualDocuments()

	d.saveTemplates("second")
	d.docRowsEqualDocuments()
}

func TestDocRows_ALargeDocumentDoesNotTravelWithItsChange(t *testing.T) {
	d := databaseCluster(t)
	small := map[string]any{"templates": []any{"a"}}
	big := map[string]any{"templates": []any{strings.Repeat("a", inlineRowBytes)}}
	if ops, err := d.leader.j.inlineDocRows(templatesDoc, small); err != nil || len(ops) == 0 {
		t.Fatalf("small: %d, %v", len(ops), err)
	}
	if ops, err := d.leader.j.inlineDocRows(templatesDoc, big); err != nil || len(ops) != 0 {
		t.Fatalf("large: %d, %v", len(ops), err)
	}
}
