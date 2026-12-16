// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnshived/internal/webauth"
)

func TestOverviewRefreshTakesOverTheBannerClass(t *testing.T) {
	src, err := os.ReadFile("status.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "a.className=b.className") {
		t.Fatal("the in-place refresh does not take over the banner's class, so its colour needs a reload")
	}
}

func TestDHCPOptionBuilderWritesNumericOptionsWithoutPrefix(t *testing.T) {
	html := string(dhcpOptionBuilderHTML("t1"))
	if !strings.Contains(html, `/^[0-9]+$/.test(name)`) {
		t.Fatal("the builder puts option: in front of numeric codes")
	}
}

func TestWatchUsersFile_CacheIsClearedBeforeTheChangeIsAnnounced(t *testing.T) {
	resetVerifyCache(t)
	path := filepath.Join(t.TempDir(), "users.json")
	store := &webauth.Store{}
	if err := store.Upsert("admin", "old-password", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, ok := vwc(store.Verify, "admin", "old-password"); !ok {
		t.Fatal("seed login failed")
	}
	oldAccepted := make(chan bool, 1)
	watchUsersFile(store, path, func() {
		_, ok := vwc(store.Verify, "admin", "old-password")
		select {
		case oldAccepted <- ok:
		default:
		}
	})
	other := &webauth.Store{}
	if err := other.Upsert("admin", "a-new-and-longer-password", "admin"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if err := other.Save(path); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-oldAccepted:
		if ok {
			t.Fatal("old password accepted after the reload was announced")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("users file change was not picked up")
	}
}
