// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"reflect"
	"strings"
	"testing"
)

func ptr[T any](v T) *T { return &v }

func TestTelemetryRows(t *testing.T) {
	busyCore := statusRow{Node: NodeConfig{Name: "core-1"}, HasSystem: true, System: systemInfo{
		LoadAvg1: 3, CPUCount: 2, MemPct: 85, UptimeSec: 90_000,
		CPUBusyPct: ptr(80), CPUStealPct: ptr(22), SwapTotalMB: ptr(int64(480)), SwapUsedMB: ptr(int64(120)),
		DiskPath: "/var/log", DiskPct: 85, DiskTotalMB: 7000, DiskUsedMB: 5900, PressureIO: ptr(10.0),
	}}
	quiet := statusRow{Node: NodeConfig{Name: "core-2"}, HasSystem: true, System: systemInfo{
		LoadAvg1: 2, CPUCount: 2, MemPct: 84, CPUBusyPct: ptr(79), CPUStealPct: ptr(0),
		SwapTotalMB: ptr(int64(0)), SwapUsedMB: ptr(int64(0)), DiskPath: "/", DiskPct: 84,
	}}
	old := statusRow{Node: NodeConfig{Name: "core-3"}, HasSystem: true, System: systemInfo{LoadAvg1: 1, MemPct: 40}}
	down := statusRow{Node: NodeConfig{Name: "core-3"}, FetchError: "refused"}
	probe := statusRow{Node: NodeConfig{Name: "probe"}}

	texts := func(r telemetryRow) (out []string) {
		for _, c := range r.Cells {
			s := c.Text
			if c.Class == "warn" {
				s += "!"
			}
			out = append(out, s)
		}
		return out
	}
	got := telemetryRows([]statusRow{busyCore, quiet, old, down, probe})
	want := [][]string{
		{"80 %!", "3.0 / 2!", "85 %!", "25 %!", "85 %!", "10.0 %!"},
		{"79 %", "2.0 / 2", "84 %", "none", "84 %", "–"},
		{"–", "1.0", "40 %", "–", "–", "–"},
		{"–", "–", "–", "–", "–", "–"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows, want %d (core nodes only)", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(texts(got[i]), want[i]) {
			t.Errorf("row %s: %q, want %q", got[i].Name, texts(got[i]), want[i])
		}
	}
	if !strings.Contains(got[0].Cells[0].Title, "steal 22 %") || !strings.Contains(got[0].Cells[4].Title, "/var/log") {
		t.Errorf("titles: %q / %q", got[0].Cells[0].Title, got[0].Cells[4].Title)
	}
	if !strings.Contains(got[1].Cells[5].Title, "psi=1") {
		t.Errorf("missing pressure must say why: %q", got[1].Cells[5].Title)
	}
	if !strings.Contains(got[3].Cells[0].Title, "not reachable") {
		t.Errorf("unreachable core: %q", got[3].Cells[0].Title)
	}
}

func TestStoreWarnings(t *testing.T) {
	row := func(role string, p map[string][]string) statusRow {
		return statusRow{Status: nodeStatus{Role: role, StoreProblems: p}}
	}
	got := storeWarnings([]statusRow{
		row("core-1", map[string][]string{"lease store": {"taking records from core-3 fails: boom", "keeps electing a new leader"}}),
		row("core-2", map[string][]string{"lease store": {"keeps electing a new leader"}}),
		row("core-3", nil),
	})
	want := []string{
		"STORE: core-1 lease store: taking records from core-3 fails: boom",
		"STORE: lease store keeps electing a new leader (seen by core-1, core-2)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("storeWarnings = %q, want %q", got, want)
	}
	for _, w := range got {
		if coherenceWarningTitle(w) == "" {
			t.Errorf("%q has no tooltip", w)
		}
	}
}
