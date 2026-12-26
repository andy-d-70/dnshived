package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDashLog_OneLinePerAppearanceAndDisappearance(t *testing.T) {
	var lines []string
	l := &dashLog{printf: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }}
	now := time.Unix(1000, 0)
	l.note(now, []string{"UNSERVED: guest for 30s", "CLOCK SKEW: core-2 is 1.5s off"}, true)
	l.note(now.Add(30*time.Second), []string{"UNSERVED: guest for 1m0s", "CLOCK SKEW: core-2 is 2.1s off"}, true)
	if len(lines) != 2 {
		t.Fatalf("a changing number is not a new warning: %q", lines)
	}
	l.note(now.Add(time.Minute), []string{"UNSERVED: office for 1s"}, false)
	got := strings.Join(lines, "\n")
	for _, want := range []string{"WARNING] UNSERVED: office", "CLEARED] UNSERVED: guest for 30s (shown for 1m0s, not every core answered)", "CLEARED] CLOCK SKEW"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestDashLog_BoundsAFlood(t *testing.T) {
	n := 0
	l := &dashLog{printf: func(string, ...any) { n++ }}
	var ws []string
	for i := range 1000 {
		ws = append(ws, fmt.Sprintf("UNSERVED: scope-%d", i))
	}
	l.note(time.Unix(1, 0), ws, true)
	if n != dashLogMax+1 {
		t.Fatalf("%d lines", n)
	}
}

func TestStoreCheckStatus(t *testing.T) {
	row := func(role string, c map[string]nodeStoreCheck) statusRow {
		var r statusRow
		r.Status.Role, r.Status.StoreCheck = role, c
		return r
	}
	now := time.Now().Unix()
	ok := map[string]nodeStoreCheck{"DNS store": {DataAt: now, Peers: map[string]nodePeerCheck{"core-2": {Result: "same", At: now}}}}
	bad := map[string]nodeStoreCheck{"DNS store": {DataAt: now, DataError: "checksum mismatch"}}
	for _, c := range []struct {
		name        string
		rows        []statusRow
		class, text string
	}{
		{"old daemons", []statusRow{row("core-1", nil)}, "dim", "not reported"},
		{"just started", []statusRow{row("core-1", map[string]nodeStoreCheck{"DNS store": {}})}, "dim", "not run yet"},
		{"sound", []statusRow{row("core-1", ok)}, "ok", "ok"},
		{"damaged", []statusRow{row("core-1", ok), row("core-2", bad)}, "crit", "core-2 DNS store: checksum mismatch"},
	} {
		text, class, _ := storeCheckStatus(c.rows)
		if class != c.class || !strings.Contains(text, c.text) {
			t.Errorf("%s: %q %q", c.name, class, text)
		}
	}
}
