// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package datarows turns the replicated part of the configuration into one row per item and back, exactly.
package datarows

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"dnshived/internal/dnsstore"
)

const (
	// TypeItem is the row type of one configuration item.
	TypeItem uint8 = 16
	// Layout numbers the rules that split the document into items.
	Layout = 1

	chunkSize = 40 << 10
)

var ErrRows = errors.New("datarows: rows do not form a document")

type kind string

const (
	kindValue kind = "v"
	kindMap   kind = "m"
	kindList  kind = "l"
)

type item struct {
	Path  []string        `json:"p"`
	Kind  kind            `json:"k"`
	Pos   int             `json:"o,omitempty"`
	Value json.RawMessage `json:"v,omitempty"`
}

// part is one piece of an item that is too large for one row.
type part struct {
	Path  []string `json:"p"`
	Index int      `json:"i"`
	Count int      `json:"n"`
	Chunk []byte   `json:"c"`
}

// Row is one row of the document.
type Row struct {
	ID   dnsstore.ID
	Body []byte
}

// Canonical is the form two documents are compared in: map keys sorted, list order kept.
func Canonical(doc any) ([]byte, error) {
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	v, err := decode(b)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func decode(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// layout says how the node at path is stored: as one value, or opened into its entries. List entries also get the
// field names their identity is made of.
func layout(path []string) (k kind, keys []string) {
	n := len(path)
	scopes := n > 0 && (path[0] == "scopes" || path[0] == "parked_scopes")
	switch {
	case n == 0, scopes && n <= 2:
		return kindMap, nil
	case scopes && n == 3 && (path[2] == "reservations" || path[2] == "shelved_reservations"):
		return kindList, []string{"id", "mac"}
	case scopes && n == 3 && path[2] == "dns_records":
		return kindList, []string{"name", "type"}
	case n == 1 && path[0] == "reservation_shelf":
		return kindList, []string{"id", "mac"}
	case n == 1 && path[0] == "global_dns_records":
		return kindList, []string{"name", "type"}
	case n == 1 && path[0] == "local_domains":
		return kindList, []string{"name"}
	case n == 2 && path[0] == "local_domains":
		return kindMap, nil
	case n == 3 && path[0] == "local_domains" && path[2] == "records":
		return kindList, []string{"host", "type"}
	}
	return kindValue, nil
}

func entryKey(v any, keys []string) string {
	m, _ := v.(map[string]any)
	field := func(k string) string { s, _ := m[k].(string); return strings.ToLower(s) }
	if keys[0] == "id" {
		if id := field("id"); id != "" {
			return "id:" + id
		}
		return field("mac")
	}
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = field(k)
	}
	return strings.Join(parts, "|")
}

// Split returns the rows of doc.
func Split(doc any) ([]Row, error) { return split(doc, layout) }

// SplitMaps returns the rows of a document whose maps are opened into their entries down to depth; everything else
// is one value each. Assemble reads both forms.
func SplitMaps(doc any, depth int) ([]Row, error) {
	return split(doc, func(path []string) (kind, []string) {
		if len(path) < depth {
			return kindMap, nil
		}
		return kindValue, nil
	})
}

func split(doc any, layout func([]string) (kind, []string)) ([]Row, error) {
	b, err := Canonical(doc)
	if err != nil {
		return nil, err
	}
	tree, err := decode(b)
	if err != nil {
		return nil, err
	}
	if _, ok := tree.(map[string]any); !ok {
		return nil, fmt.Errorf("%w: the document is not an object", ErrRows)
	}
	var rows []Row
	var walk func(path []string, pos int, v any) error
	walk = func(path []string, pos int, v any) error {
		want, keys := layout(path)
		switch node := v.(type) {
		case map[string]any:
			if want != kindMap {
				break
			}
			if err := appendRows(&rows, item{Path: path, Kind: kindMap, Pos: pos}); err != nil {
				return err
			}
			names := make([]string, 0, len(node))
			for name := range node {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if err := walk(append(slices.Clip(path), name), 0, node[name]); err != nil {
					return err
				}
			}
			return nil
		case []any:
			if want != kindList {
				break
			}
			if err := appendRows(&rows, item{Path: path, Kind: kindList, Pos: pos}); err != nil {
				return err
			}
			seen := map[string]int{}
			for i, e := range node {
				key := entryKey(e, keys)
				name := key + "#" + strconv.Itoa(seen[key])
				seen[key]++
				if err := walk(append(slices.Clip(path), name), i, e); err != nil {
					return err
				}
			}
			return nil
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return appendRows(&rows, item{Path: path, Kind: kindValue, Pos: pos, Value: raw})
	}
	if err := walk([]string{}, 0, tree); err != nil {
		return nil, err
	}
	return rows, nil
}

func rowID(path []string, index int) (id dnsstore.ID, err error) {
	b, err := json.Marshal(path)
	if err != nil {
		return id, err
	}
	sum := sha256.Sum256(append(b, strconv.Itoa(index)...))
	copy(id[:], sum[:])
	return id, nil
}

func appendRows(rows *[]Row, it item) error {
	body, err := json.Marshal(it)
	if err != nil {
		return err
	}
	var bodies [][]byte
	if len(body) <= dnsstore.MaxRow {
		bodies = [][]byte{body}
	} else {
		n := (len(body) + chunkSize - 1) / chunkSize
		for i := range n {
			p, err := json.Marshal(part{Path: it.Path, Index: i, Count: n, Chunk: body[i*chunkSize : min((i+1)*chunkSize, len(body))]})
			if err != nil {
				return err
			}
			bodies = append(bodies, p)
		}
	}
	for i, b := range bodies {
		id, err := rowID(it.Path, i)
		if err != nil {
			return err
		}
		*rows = append(*rows, Row{ID: id, Body: b})
	}
	return nil
}

// items decodes the rows and puts split items together again.
func items(rows []Row) ([]item, error) {
	var out []item
	parts := map[string][]part{}
	for _, r := range rows {
		// A row is an item or a part of one; only a part has a count.
		var row struct {
			item
			Index int    `json:"i"`
			Count int    `json:"n"`
			Chunk []byte `json:"c"`
		}
		if err := json.Unmarshal(r.Body, &row); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRows, err)
		}
		if row.Count > 0 {
			key := strings.Join(row.Path, "\x00")
			parts[key] = append(parts[key], part{Path: row.Path, Index: row.Index, Count: row.Count, Chunk: row.Chunk})
			continue
		}
		out = append(out, row.item)
	}
	for _, ps := range parts {
		slices.SortFunc(ps, func(a, b part) int { return a.Index - b.Index })
		var body []byte
		for i, p := range ps {
			if p.Index != i || p.Count != len(ps) {
				return nil, fmt.Errorf("%w: %v has missing parts", ErrRows, p.Path)
			}
			body = append(body, p.Chunk...)
		}
		var it item
		if err := json.Unmarshal(body, &it); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRows, err)
		}
		out = append(out, it)
	}
	return out, nil
}

// Assemble builds the document from its rows. A missing parent or list position is an error, never skipped.
func Assemble(rows []Row) (any, error) {
	all, err := items(rows)
	if err != nil {
		return nil, err
	}
	children := map[string][]item{}
	var root *item
	for i := range all {
		it := &all[i]
		if len(it.Path) == 0 {
			if root != nil {
				return nil, fmt.Errorf("%w: two roots", ErrRows)
			}
			root = it
			continue
		}
		parent := strings.Join(it.Path[:len(it.Path)-1], "\x00") + "\x00" + strconv.Itoa(len(it.Path)-1)
		children[parent] = append(children[parent], *it)
	}
	if root == nil {
		return nil, fmt.Errorf("%w: no root", ErrRows)
	}
	used := 1
	var build func(it item) (any, error)
	build = func(it item) (any, error) {
		kids := children[strings.Join(it.Path, "\x00")+"\x00"+strconv.Itoa(len(it.Path))]
		used += len(kids)
		switch it.Kind {
		case kindValue:
			return decode(it.Value)
		case kindMap:
			m := make(map[string]any, len(kids))
			for _, k := range kids {
				v, err := build(k)
				if err != nil {
					return nil, err
				}
				m[k.Path[len(k.Path)-1]] = v
			}
			return m, nil
		case kindList:
			slices.SortFunc(kids, func(a, b item) int { return a.Pos - b.Pos })
			l := make([]any, 0, len(kids))
			for i, k := range kids {
				if k.Pos != i {
					return nil, fmt.Errorf("%w: %v has a gap or a double position", ErrRows, it.Path)
				}
				v, err := build(k)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			return l, nil
		}
		return nil, fmt.Errorf("%w: unknown kind %q", ErrRows, it.Kind)
	}
	doc, err := build(*root)
	if err != nil {
		return nil, err
	}
	if used != len(all) {
		return nil, fmt.Errorf("%w: %d items have no parent", ErrRows, len(all)-used)
	}
	return doc, nil
}
