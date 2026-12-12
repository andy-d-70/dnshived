// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package datastore

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func cluster() *config.Cluster {
	return &config.Cluster{ClusterID: "c1", NodeID: "n1", Role: config.RoleCore1, ControlAddr: "192.0.2.1:9443", PSK: "0123456789abcdef0123456789abcdef"}
}

func TestFilesWritesWhatConfigSaveWrote(t *testing.T) {
	a, b := filepath.Join(t.TempDir(), "cluster.json"), filepath.Join(t.TempDir(), "cluster.json")
	if err := config.Save(a, cluster()); err != nil {
		t.Fatal(err)
	}
	if err := Save(b, cluster()); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(a)
	got, err := os.ReadFile(b)
	if err != nil || len(want) == 0 || !bytes.Equal(want, got) {
		t.Fatalf("different bytes: %v\n%s\n%s", err, want, got)
	}
	c, err := Load(b)
	if err != nil || c.ClusterID != "c1" || Source() != "files" {
		t.Fatalf("load: %+v %v %s", c, err, Source())
	}
}

func TestCreateKeepsTheBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cluster.json")
	raw := []byte(`{"cluster_id":"c1", "unknown_field": 1}`)
	if err := Create(path, raw); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, raw) {
		t.Errorf("content = %s", got)
	}
}

func TestPending(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := LoadPending(dir); ok || err != nil {
		t.Fatalf("nothing staged: %v %v", ok, err)
	}
	if err := DiscardPending(dir); err != nil {
		t.Fatal(err)
	}
	if err := SavePending(dir, cluster()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "candidate.json")); err != nil {
		t.Fatalf("the file keeps its name: %v", err)
	}
	if c, ok, err := LoadPending(dir); !ok || err != nil || c.ClusterID != "c1" {
		t.Fatalf("staged: %v %v", ok, err)
	}
	if err := DiscardPending(dir); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := LoadPending(dir); ok {
		t.Error("still staged")
	}
	if err := os.WriteFile(filepath.Join(dir, "candidate.json"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPending(dir); err == nil {
		t.Error("a damaged candidate must be an error, not nothing")
	}
}

func TestStamps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cluster.json")
	if _, err := StampOf(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no document: %v", err)
	}
	if _, err := PendingStamp(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("nothing staged: %v", err)
	}
	if err := Save(path, cluster()); err != nil {
		t.Fatal(err)
	}
	first, err := StampOf(path)
	if again, _ := StampOf(path); err != nil || again != first {
		t.Fatalf("unchanged document, changed stamp: %v %v %v", first, again, err)
	}
	next := cluster()
	next.NodeID = "n2-longer"
	if err := Save(path, next); err != nil {
		t.Fatal(err)
	}
	if second, _ := StampOf(path); second == first || second.String() == first.String() {
		t.Error("a saved change must change the stamp")
	}
	if err := SavePending(dir, next); err != nil {
		t.Fatal(err)
	}
	if _, err := PendingStamp(dir); err != nil {
		t.Fatal(err)
	}
}

// The daemon and the journal must not go around this package, or a later storage misses their data.
func TestNothingGoesAroundTheDatastore(t *testing.T) {
	forbidden := map[string]bool{"Load": true, "Save": true, "LoadSplit": true, "SaveSplit": true}
	for _, dir := range []string{"../../cmd/dnshived", "../cfgjournal"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			tree, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(tree, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "config" && forbidden[sel.Sel.Name] {
					t.Errorf("%s: config.%s: use the datastore package", fset.Position(sel.Pos()), sel.Sel.Name)
				}
				return true
			})
		}
	}
}
