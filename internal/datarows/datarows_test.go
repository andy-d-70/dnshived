// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package datarows

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"dnshived/internal/dnsstore"
)

func roundTrip(t *testing.T, text string) []Row {
	t.Helper()
	doc, err := decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	want, err := Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := Split(doc)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[dnsstore.ID]bool{}
	for _, r := range rows {
		if ids[r.ID] {
			t.Fatalf("two rows share an id: %s", r.Body)
		}
		ids[r.ID] = true
		if len(r.Body) > dnsstore.MaxRow {
			t.Fatalf("row of %d bytes", len(r.Body))
		}
	}
	// Order of the rows must not matter.
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	got, err := Assemble(rows)
	if err != nil {
		t.Fatal(err)
	}
	have, err := Canonical(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, have) {
		t.Fatalf("round trip changed the document\nwant %.300s\ngot  %.300s", want, have)
	}
	return rows
}

func TestRoundTrip(t *testing.T) {
	big := strings.Repeat("x", 200<<10)
	for name, text := range map[string]string{
		"empty":            `{}`,
		"empty containers": `{"scopes":{},"local_domains":[],"global_dns_records":[],"parked_scopes":{"p":{}}}`,
		"nulls":            `{"scopes":null,"local_domains":null,"x":null}`,
		"numbers":          `{"a":9007199254740993,"b":1.5,"c":-0}`,
		"scope":            `{"scopes":{"a":{"vlan":10,"reservations":[{"mac":"AA","ip":"1"},{"id":"r-1","mac":"AA","ip":"2"}],"dns_records":[{"name":"b","type":"A","value":"1"},{"name":"a","type":"A","value":"2"},{"name":"b","type":"A","value":"3"}],"dhcp_options":["x","y"]}}}`,
		"domains":          `{"local_domains":[{"name":"z.lan","records":[{"host":"h","type":"A"},{"host":"h","type":"A"}]},{"name":"a.lan"},{"name":"z.lan"}]}`,
		"wrong shapes":     `{"scopes":[1],"local_domains":{"a":1},"global_dns_records":["s",1,null]}`,
		"keys with marks":  `{"scopes":{"a#0":{},"a|b":{},"":{"":1}}}`,
		"large value":      `{"scopes":{"a":{"note":"` + big + `"}},"other":"` + big + `"}`,
	} {
		t.Run(name, func(t *testing.T) { roundTrip(t, text) })
	}
}

func TestAssembleRefusesIncompleteRows(t *testing.T) {
	rows := roundTrip(t, `{"global_dns_records":[{"name":"a","type":"A"},{"name":"b","type":"A"},{"name":"c","type":"A"}],"s":"`+strings.Repeat("y", 100<<10)+`"}`)
	for i := range rows {
		less := append(append([]Row(nil), rows[:i]...), rows[i+1:]...)
		doc, err := Assemble(less)
		if err == nil {
			// Only a leaf with nothing after it may vanish unnoticed by structure; the trial compares for that.
			full, _ := Assemble(rows)
			a, _ := Canonical(full)
			b, _ := Canonical(doc)
			if bytes.Equal(a, b) {
				t.Errorf("dropping row %d changed nothing", i)
			}
			continue
		}
		if !errors.Is(err, ErrRows) {
			t.Errorf("row %d: %v", i, err)
		}
	}
}

func TestTrial(t *testing.T) {
	dir := t.TempDir()
	keys := dnsstore.StaticKeys{Cur: 1, Epochs: map[uint32][]byte{1: bytes.Repeat([]byte{7}, 32)}}
	var recs []string
	for i := range 45000 {
		recs = append(recs, fmt.Sprintf(`{"host":"h%d","type":"A","value":"192.0.2.1"}`, i))
	}
	doc, err := decode([]byte(`{"local_domains":[{"name":"a.lan","records":[` + strings.Join(recs, ",") + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Trial(dir, keys, doc)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows < 45000 || rep.Bytes == 0 {
		t.Errorf("report = %+v", rep)
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("the scratch database was left behind: %v %v", left, err)
	}
}
