// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package sysinfo

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fakeProc(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCPUMeter_BusyAndStealBetweenTwoSamples(t *testing.T) {
	root := fakeProc(t, map[string]string{"stat": "cpu  100 0 100 700 50 0 0 50 0 0\n"})
	start := time.Unix(1000, 0)
	m := newCPUMeter(root, start)
	if busy, _ := m.read(start.Add(time.Second)); busy != nil {
		t.Fatalf("no sample interval yet: busy %d", *busy)
	}
	// +200 user, +100 system, +500 idle, +200 steal = 1000 ticks
	os.WriteFile(filepath.Join(root, "stat"), []byte("cpu  300 0 200 1200 50 0 0 250 0 0\n"), 0o644)
	busy, steal := m.read(start.Add(10 * time.Second))
	if busy == nil || *busy != 30 || *steal != 20 {
		t.Fatalf("busy %v steal %v, want 30 and 20", busy, steal)
	}
	again, _ := m.read(start.Add(11 * time.Second))
	if again == nil || *again != 30 {
		t.Fatalf("a request right after another keeps the last figure: %v", again)
	}
}

func TestSwapAndPressure(t *testing.T) {
	root := fakeProc(t, map[string]string{
		"meminfo":     "MemTotal: 2048000 kB\nMemAvailable: 1024000 kB\nSwapTotal: 491520 kB\nSwapFree: 460800 kB\n",
		"pressure/io": "some avg10=0.08 avg60=0.89 avg300=1.12 total=3\nfull avg10=0.00 avg60=0.10 avg300=0.00 total=1\n",
	})
	total, used := swap(root)
	if total == nil || *total != 480 || *used != 30 {
		t.Fatalf("swap total %v used %v, want 480 and 30", total, used)
	}
	if p := pressure(root, "io"); p == nil || *p != 0.89 {
		t.Fatalf("io pressure = %v, want 0.89", p)
	}
	if p := pressure(root, "cpu"); p != nil {
		t.Fatalf("a kernel without the file reports nothing: %v", *p)
	}
}

func TestFullestDisk(t *testing.T) {
	d := t.TempDir()
	got := fullestDisk([]string{filepath.Join(d, "missing"), d})
	if got.Path != d || got.TotalMB <= 0 || got.Pct < 0 || got.Pct > 100 {
		t.Fatalf("disk = %+v, want figures for %s", got, d)
	}
	if got := fullestDisk([]string{filepath.Join(d, "missing")}); got.Path != "" {
		t.Fatalf("nothing readable: %+v", got)
	}
}
