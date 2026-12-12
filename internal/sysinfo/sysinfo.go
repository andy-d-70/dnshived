// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package sysinfo reads system metrics from /proc for the /api/v1/system
// endpoint.
package sysinfo

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Info contains system-level metrics.
type Info struct {
	LoadAvg1    float64 `json:"load_avg_1"`
	LoadAvg5    float64 `json:"load_avg_5"`
	LoadAvg15   float64 `json:"load_avg_15"`
	CPUCount    int     `json:"cpu_count"`
	MemTotalMB  int64   `json:"memory_total_mb"`
	MemUsedMB   int64   `json:"memory_used_mb"`
	MemPct      int     `json:"memory_used_pct"`
	UptimeSec   int64   `json:"uptime_seconds"`
	CollectedAt string  `json:"collected_at"`
	// OS is this host's own short OS identification (e.g. "Debian GNU/Linux 13
	// (trixie)").
	OS string `json:"os,omitempty"`

	// Absent means not known: an older daemon, the first moments after a start, or a kernel without the figure.
	CPUBusyPct     *int     `json:"cpu_busy_pct,omitempty"`
	CPUStealPct    *int     `json:"cpu_steal_pct,omitempty"`
	SwapTotalMB    *int64   `json:"swap_total_mb,omitempty"`
	SwapUsedMB     *int64   `json:"swap_used_mb,omitempty"`
	DiskPath       string   `json:"disk_path,omitempty"`
	DiskTotalMB    int64    `json:"disk_total_mb,omitempty"`
	DiskUsedMB     int64    `json:"disk_used_mb,omitempty"`
	DiskPct        int      `json:"disk_used_pct,omitempty"`
	PressureIO     *float64 `json:"pressure_io_avg60,omitempty"`
	PressureCPU    *float64 `json:"pressure_cpu_avg60,omitempty"`
	PressureMemory *float64 `json:"pressure_memory_avg60,omitempty"`
}

var cpu = newCPUMeter("/proc", time.Now())

// writtenDirs are where dnshived writes; the fullest of their filesystems is reported.
var writtenDirs = []string{"/var/lib/dnshived", "/var/log", "/etc/dnshived"}

// Collect reads system info from /proc.
func Collect() Info {
	info := Info{CollectedAt: time.Now().UTC().Format(time.RFC3339)}

	// Load average
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			info.LoadAvg1, _ = strconv.ParseFloat(fields[0], 64)
			info.LoadAvg5, _ = strconv.ParseFloat(fields[1], 64)
			info.LoadAvg15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}

	// CPU count
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		info.CPUCount = strings.Count(string(data), "processor\t:")
	}

	// Memory
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var total, available int64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, _ := strconv.ParseInt(fields[1], 10, 64)
			switch fields[0] {
			case "MemTotal:":
				total = val / 1024 // kB → MB
			case "MemAvailable:":
				available = val / 1024
			}
		}
		info.MemTotalMB = total
		info.MemUsedMB = total - available
		if total > 0 {
			info.MemPct = int(info.MemUsedMB * 100 / total)
		}
	}

	// Uptime
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 1 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				info.UptimeSec = int64(f)
			}
		}
	}

	info.OS = readOSPrettyName()

	info.CPUBusyPct, info.CPUStealPct = cpu.read(time.Now())
	info.SwapTotalMB, info.SwapUsedMB = swap("/proc")
	d := fullestDisk(writtenDirs)
	info.DiskPath, info.DiskTotalMB, info.DiskUsedMB, info.DiskPct = d.Path, d.TotalMB, d.UsedMB, d.Pct
	info.PressureIO, info.PressureCPU, info.PressureMemory = pressure("/proc", "io"), pressure("/proc", "cpu"), pressure("/proc", "memory")

	return info
}

// readOSPrettyName parses /etc/os-release's PRETTY_NAME= line.
func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "PRETTY_NAME=") {
			continue
		}
		v := strings.TrimPrefix(line, "PRETTY_NAME=")
		return strings.Trim(v, "\"")
	}
	return ""
}
