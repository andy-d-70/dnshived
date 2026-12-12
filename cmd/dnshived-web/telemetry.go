// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type telemetryCell struct{ Text, Title, Class string }

type telemetryRow struct {
	Name, Title string
	// Cells: CPU, load, memory, swap, disk, disk pressure.
	Cells [6]telemetryCell
}

const (
	cpuWarnPct    = 80
	memWarnPct    = 85
	swapWarnPct   = 25
	diskWarnPct   = 85
	ioWaitWarnPct = 10.0

	notReported = "not reported: the core runs an older version, or its daemon has only just started"
	noPressure  = "this kernel gives no pressure figures (RHEL family: usually only when booted with psi=1)"
)

func cell(text, title string, warn bool) telemetryCell {
	c := telemetryCell{Text: text, Title: title}
	if warn {
		c.Class = "warn"
	}
	return c
}

func unknown(why string) telemetryCell { return telemetryCell{Text: "–", Title: why, Class: "dim"} }

// telemetryRows is the Overview's table of core nodes.
func telemetryRows(rows []statusRow) []telemetryRow {
	var out []telemetryRow
	for _, row := range rows {
		name := row.Node.Name
		if !isCoreRole(name) {
			continue
		}
		t := telemetryRow{Name: name}
		if row.FetchError != "" || !row.HasSystem {
			for i := range t.Cells {
				t.Cells[i] = unknown("core not reachable")
			}
			out = append(out, t)
			continue
		}
		s := row.System
		if s.UptimeSec > 0 {
			t.Title = "up " + (time.Duration(s.UptimeSec) * time.Second).Truncate(time.Hour).String()
		}
		if s.OS != "" {
			t.Title = strings.TrimPrefix(t.Title+" · "+s.OS, " · ")
		}
		for i := range t.Cells {
			t.Cells[i] = unknown(notReported)
		}
		if s.CPUBusyPct != nil {
			title := "busy share of all CPUs"
			if s.CPUStealPct != nil {
				title += fmt.Sprintf(" · steal %d %%", *s.CPUStealPct)
			}
			if s.PressureCPU != nil {
				title += fmt.Sprintf(" · CPU pressure %.1f %%", *s.PressureCPU)
			}
			t.Cells[0] = cell(fmt.Sprintf("%d %%", *s.CPUBusyPct), title, *s.CPUBusyPct >= cpuWarnPct)
		}
		load := fmt.Sprintf("%.1f", s.LoadAvg1)
		if s.CPUCount > 0 {
			load += fmt.Sprintf(" / %d", s.CPUCount)
		}
		t.Cells[1] = cell(load, fmt.Sprintf("1-minute load / CPUs · 5 minutes %.1f", s.LoadAvg5), s.CPUCount > 0 && s.LoadAvg1 > float64(s.CPUCount))
		mem := fmt.Sprintf("%d of %d MB, without reclaimable cache", s.MemUsedMB, s.MemTotalMB)
		if s.PressureMemory != nil {
			mem += fmt.Sprintf(" · memory pressure %.1f %%", *s.PressureMemory)
		}
		t.Cells[2] = cell(fmt.Sprintf("%d %%", s.MemPct), mem, s.MemPct >= memWarnPct)
		if s.SwapTotalMB != nil && s.SwapUsedMB != nil {
			if *s.SwapTotalMB == 0 {
				t.Cells[3] = telemetryCell{Text: "none", Title: "this host has no swap", Class: "dim"}
			} else {
				pct := int(*s.SwapUsedMB * 100 / *s.SwapTotalMB)
				t.Cells[3] = cell(fmt.Sprintf("%d %%", pct), fmt.Sprintf("%d of %d MB swap used", *s.SwapUsedMB, *s.SwapTotalMB), pct >= swapWarnPct)
			}
		}
		if s.DiskPath != "" {
			t.Cells[4] = cell(fmt.Sprintf("%d %%", s.DiskPct), fmt.Sprintf("fullest filesystem dnshived writes to (%s): %d of %d MB", s.DiskPath, s.DiskUsedMB, s.DiskTotalMB), s.DiskPct >= diskWarnPct)
		}
		switch {
		case s.PressureIO != nil:
			t.Cells[5] = cell(fmt.Sprintf("%.1f %%", *s.PressureIO), "disk pressure: share of the last 60 s in which something waited for the disk", *s.PressureIO >= ioWaitWarnPct)
		case s.CPUBusyPct != nil:
			t.Cells[5] = unknown(noPressure)
		}
		out = append(out, t)
	}
	return out
}

const electing = "keeps electing a new leader"

// storeWarnings reports the replicated stores' own complaints; many elections are one line per store.
func storeWarnings(rows []statusRow) []string {
	var out []string
	elect := map[string][]string{}
	for _, row := range rows {
		for store, problems := range row.Status.StoreProblems {
			for _, p := range problems {
				if p == electing {
					elect[store] = append(elect[store], row.Status.Role)
					continue
				}
				out = append(out, fmt.Sprintf("STORE: %s %s: %s", row.Status.Role, store, p))
			}
		}
	}
	for store, roles := range elect {
		slices.Sort(roles)
		out = append(out, fmt.Sprintf("STORE: %s %s (seen by %s)", store, electing, strings.Join(roles, ", ")))
	}
	slices.Sort(out)
	return out
}
