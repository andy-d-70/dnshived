// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package sysinfo

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// cpuInterval is the shortest span a CPU share is computed over.
const cpuInterval = 5 * time.Second

type cpuTimes struct{ busy, steal, total uint64 }

// cpuMeter turns the kernel's running counters into the share since the previous reading.
type cpuMeter struct {
	root string

	mu          sync.Mutex
	prev        cpuTimes
	at          time.Time
	busy, steal *int
}

func newCPUMeter(root string, now time.Time) *cpuMeter {
	return &cpuMeter{root: root, prev: readCPUTimes(root), at: now}
}

func (m *cpuMeter) read(now time.Time) (busy, steal *int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.Sub(m.at) >= cpuInterval {
		cur := readCPUTimes(m.root)
		if cur.total > m.prev.total && cur.busy >= m.prev.busy && cur.steal >= m.prev.steal {
			span := cur.total - m.prev.total
			b, s := int((cur.busy-m.prev.busy)*100/span), int((cur.steal-m.prev.steal)*100/span)
			m.busy, m.steal = &b, &s
		}
		m.prev, m.at = cur, now
	}
	return m.busy, m.steal
}

func readCPUTimes(root string) cpuTimes {
	data, err := os.ReadFile(filepath.Join(root, "stat"))
	if err != nil {
		return cpuTimes{}
	}
	line, _, _ := strings.Cut(string(data), "\n")
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return cpuTimes{}
	}
	var v [8]uint64 // user nice system idle iowait irq softirq steal
	var t cpuTimes
	for i := range v {
		v[i], _ = strconv.ParseUint(f[i+1], 10, 64)
		t.total += v[i]
	}
	t.busy = v[0] + v[1] + v[2] + v[5] + v[6]
	t.steal = v[7]
	return t
}

func swap(root string) (totalMB, usedMB *int64) {
	data, err := os.ReadFile(filepath.Join(root, "meminfo"))
	if err != nil {
		return nil, nil
	}
	var total, free int64
	seen := false
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		val, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "SwapTotal:":
			total, seen = val, true
		case "SwapFree:":
			free = val
		}
	}
	if !seen {
		return nil, nil
	}
	t, u := total/1024, (total-free)/1024
	return &t, &u
}

// pressure is the "some avg60" figure of /proc/pressure/<what>; nil when the kernel does not provide it.
func pressure(root, what string) *float64 {
	data, err := os.ReadFile(filepath.Join(root, "pressure", what))
	if err != nil {
		return nil
	}
	line, _, _ := strings.Cut(string(data), "\n")
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, "avg60="); ok {
			if p, err := strconv.ParseFloat(v, 64); err == nil {
				return &p
			}
		}
	}
	return nil
}

type disk struct {
	Path            string
	TotalMB, UsedMB int64
	Pct             int
}

// fullestDisk is the fullest filesystem among paths, counted like df (reserved blocks are not usable space).
func fullestDisk(paths []string) disk {
	var out disk
	for _, p := range paths {
		var st syscall.Statfs_t
		if syscall.Statfs(p, &st) != nil || st.Blocks == 0 {
			continue
		}
		used := st.Blocks - st.Bfree
		if used+st.Bavail == 0 {
			continue
		}
		pct := int((used*100 + used + st.Bavail - 1) / (used + st.Bavail))
		if out.Path == "" || pct > out.Pct {
			size := uint64(st.Bsize)
			out = disk{Path: p, TotalMB: int64(st.Blocks * size >> 20), UsedMB: int64(used * size >> 20), Pct: pct}
		}
	}
	return out
}
