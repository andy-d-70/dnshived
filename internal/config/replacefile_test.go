// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	check := func(p, content string, mode os.FileMode) {
		t.Helper()
		got, err := os.ReadFile(p)
		if err != nil || string(got) != content {
			t.Fatalf("content = %q %v", got, err)
		}
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != mode {
			t.Fatalf("mode = %v %v, want %v", st.Mode().Perm(), err, mode)
		}
	}
	if err := ReplaceFile(path, []byte("one"), 0o640); err != nil {
		t.Fatal(err)
	}
	check(path, "one", 0o640)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(path, []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(path, "two", 0o600)

	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(link, []byte("three"), 0o640); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v %v", st, err)
	}
	check(path, "three", 0o600)

	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 2 {
		t.Errorf("temporary files left: %v %v", left, err)
	}
}

func TestReplaceFileFailureKeepsTheOld(t *testing.T) {
	if os.Geteuid() == 0 {
		// Root ignores directory permissions: make the target something a rename cannot replace.
		path := filepath.Join(t.TempDir(), "f")
		if err := os.MkdirAll(filepath.Join(path, "inside"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := ReplaceFile(path, []byte("x"), 0o640); err == nil {
			t.Fatal("want an error")
		}
		left, err := os.ReadDir(filepath.Dir(path))
		if err != nil || len(left) != 1 {
			t.Errorf("temporary files left: %v %v", left, err)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if err := ReplaceFile(path, []byte("new"), 0o640); err == nil {
		t.Fatal("want an error")
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Errorf("content = %q", got)
	}
}
