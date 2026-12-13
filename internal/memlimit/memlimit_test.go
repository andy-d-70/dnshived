// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package memlimit

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
)

func TestMemTotal(t *testing.T) {
	for name, tc := range map[string]struct {
		in   string
		want int64
		bad  bool
	}{
		"usual":     {in: "MemTotal:  990000 kB\nMemFree: 1 kB\n", want: 990000 << 10},
		"not first": {in: "MemFree: 1 kB\nMemTotal: 2048 kB\n", want: 2 << 20},
		"missing":   {in: "MemFree: 1 kB\n", bad: true},
		"garbage":   {in: "MemTotal: many kB\n", bad: true},
		"negative":  {in: "MemTotal: -5 kB\n", bad: true},
		"overflow":  {in: "MemTotal: 9223372036854775807 kB\n", bad: true},
		"empty":     {in: "", bad: true},
	} {
		got, err := memTotal(strings.NewReader(tc.in))
		if (err != nil) != tc.bad || got != tc.want {
			t.Errorf("%s: got %d, %v", name, got, err)
		}
	}
}

func TestHostShare(t *testing.T) {
	file := filepath.Join(t.TempDir(), "meminfo")
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("MemTotal: 1048576 kB\n")
	if got, err := hostShare(file, 40); err != nil || got != (1<<30)/100*40 {
		t.Errorf("40%% of 1 GiB: %d, %v", got, err)
	}
	for _, p := range []int{0, -1, 101} {
		if _, err := hostShare(file, p); err == nil {
			t.Errorf("share %d accepted", p)
		}
	}
	write("MemTotal: 102400 kB\n")
	if got, err := hostShare(file, 15); err != nil || got != minLimit {
		t.Errorf("small host: %d, %v, want the floor", got, err)
	}
}

func TestApply(t *testing.T) {
	old := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(old)

	t.Setenv("GOMEMLIMIT", "123MiB")
	msg, err := Apply(40)
	if err != nil || !strings.Contains(msg, "GOMEMLIMIT=123MiB") {
		t.Fatalf("with GOMEMLIMIT: %q, %v", msg, err)
	}
	if got := debug.SetMemoryLimit(-1); got != old {
		t.Errorf("GOMEMLIMIT was overridden: limit %d, was %d", got, old)
	}
	if r, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prGetTHPDisable, 0, 0); errno != 0 || r != 1 {
		t.Errorf("huge pages not off for the process: %d, %v", r, errno)
	}

	t.Setenv("GOMEMLIMIT", "")
	want, err := hostShare("/proc/meminfo", 40)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(40); err != nil {
		t.Fatal(err)
	}
	if got := debug.SetMemoryLimit(-1); got != want {
		t.Errorf("limit %d, want %d", got, want)
	}
}

// Under memory pressure the kernel must never pick the web interface and must avoid what keeps clients served.
func TestUnitsOOMScores(t *testing.T) {
	want := map[string]string{
		"dnshived-web.service": "-1000", "dnshived-web-helper.service": "-900", "dnshived-helper.service": "-900",
		"dnshived-keepalived.service": "-900", "dnshived-keepalived-mgmt.service": "-900",
		"dnshived-dhcp-relay.service": "-900", "dnshived-dnsrelay.service": "-900", "dnshived-dnsmasq@.service": "-900",
		"dnshived.service": "",
	}
	for unit, score := range want {
		data, err := os.ReadFile(filepath.Join("..", "..", "packaging", "systemd", unit))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		_, service, _ := strings.Cut(string(data), "[Service]\n")
		service, _, _ = strings.Cut(service, "[Install]")
		for line := range strings.Lines(service) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "OOMScoreAdjust="); ok {
				got = v
			}
		}
		if got != score {
			t.Errorf("%s: OOMScoreAdjust %q, want %q", unit, got, score)
		}
	}
}
