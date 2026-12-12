// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/daemonstatus"
)

func appliedAgent(t *testing.T, active string, uptime int64) *Agent {
	t.Helper()
	a := &Agent{}
	a.unitsOnce.Do(func() {})
	since := time.Now().Add(-time.Duration(uptime) * time.Second)
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
		return map[string]daemonstatus.Status{"u.service": {ActiveState: active, UptimeSec: uptime, ActiveSince: since}}
	})
	return a
}

func TestAppliedOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.conf")
	if err := os.WriteFile(path, []byte("x=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if !appliedAgent(t, "active", 60).appliedOnDisk(path, "x=1\n", "u.service") {
		t.Error("unit started after the file was written and the file matches: applied")
	}
	if appliedAgent(t, "active", 60).appliedOnDisk(path, "x=2\n", "u.service") {
		t.Error("different content is not applied")
	}
	if appliedAgent(t, "inactive", 60).appliedOnDisk(path, "x=1\n", "u.service") {
		t.Error("a stopped unit applies nothing")
	}
	if appliedAgent(t, "active", 7200).appliedOnDisk(path, "x=1\n", "u.service") {
		t.Error("a unit running since before the file was written may run an older config")
	}
	written := time.Now().Add(-10 * time.Second)
	if err := os.Chtimes(path, written, written); err != nil {
		t.Fatal(err)
	}
	if !appliedAgent(t, "active", 9).appliedOnDisk(path, "x=1\n", "u.service") {
		t.Error("a unit restarted right after the write (the normal apply) uses the file")
	}
	if appliedAgent(t, "active", 60).appliedOnDisk(filepath.Join(t.TempDir(), "none"), "x=1\n", "u.service") {
		t.Error("a missing file is not applied")
	}
}

func TestDNSRelayStartRecord_OnlyForTheSameProcess(t *testing.T) {
	pid := 42
	a := &Agent{dataDir: t.TempDir()}
	a.unitsOnce.Do(func() {})
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
		return map[string]daemonstatus.Status{"dnshived-dnsrelay.service": {ActiveState: "active", PID: pid}}
	})
	if got := a.dnsRelayStartedWith(); got != "" {
		t.Fatalf("no record yet: %q", got)
	}
	a.recordDNSRelayStart("cache-1")
	if got := a.dnsRelayStartedWith(); got != "cache-1" {
		t.Fatalf("same process: %q, want cache-1", got)
	}
	pid = 43
	a.units.Invalidate()
	if got := a.dnsRelayStartedWith(); got != "" {
		t.Fatalf("another process may run other cache settings: %q", got)
	}
}
