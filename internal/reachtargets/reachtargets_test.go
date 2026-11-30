// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package reachtargets

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
)

type fakeNet struct {
	mu   sync.Mutex
	down map[[4]byte]bool
}

func (f *fakeNet) set(addr string, down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down[netip.MustParseAddr(addr).As4()] = down
}

func (f *fakeNet) probe(_ context.Context, ip [4]byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.down[ip], nil
}

func newMon(f *fakeNet, gw string) *Monitor {
	m := New(f.probe)
	m.gateway = func() (netip.Addr, error) {
		if gw == "" {
			return netip.Addr{}, errors.New("no route")
		}
		return netip.MustParseAddr(gw), nil
	}
	return m
}

func rounds(m *Monitor, n int) {
	for range n {
		m.Round(context.Background())
	}
}

func TestValidate(t *testing.T) {
	for _, tt := range []struct {
		addrs []string
		ok    bool
	}{
		{nil, true},
		{[]string{"10.0.0.1"}, true},
		{[]string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, true},
		{[]string{"10.0.0.1", "10.0.0.2"}, false},
		{[]string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}, false},
		{[]string{"10.0.0.1", "10.0.0.1", "10.0.0.3"}, false},
		{[]string{"fe80::1"}, false},
		{[]string{"127.0.0.1"}, false},
		{[]string{"host.example"}, false},
	} {
		if err := Validate(tt.addrs); (err == nil) != tt.ok {
			t.Errorf("Validate(%v) = %v, want ok %v", tt.addrs, err, tt.ok)
		}
	}
}

func TestVerdict_MajorityAndDebounce(t *testing.T) {
	f := &fakeNet{down: map[[4]byte]bool{}}
	m := newMon(f, "")
	m.SetTargets([]string{"10.0.0.1", "10.0.0.2", "10.0.0.3"})
	if ok, _ := m.Verdict(); ok {
		t.Fatal("no probe yet must not count as reached")
	}
	rounds(m, 5)
	if ok, why := m.Verdict(); !ok {
		t.Fatalf("all up: %s", why)
	}
	f.set("10.0.0.1", true)
	f.set("10.0.0.2", true)
	rounds(m, 2)
	if ok, why := m.Verdict(); !ok {
		t.Fatalf("two misses are debounced: %s", why)
	}
	rounds(m, 1)
	ok, why := m.Verdict()
	if ok || !strings.Contains(why, "reaches 1 of 3") {
		t.Fatalf("three misses: ok %v, %s", ok, why)
	}
	f.set("10.0.0.2", false)
	rounds(m, 1)
	if ok, why := m.Verdict(); ok {
		t.Fatalf("one answer after three misses is not enough yet: %s", why)
	}
	rounds(m, 2)
	if ok, why := m.Verdict(); !ok {
		t.Fatalf("a target is back after three answers (fewer than 3 misses in the last 5): %s", why)
	}
}

func TestSetTargets_DefaultGatewayAndKeepHistory(t *testing.T) {
	f := &fakeNet{down: map[[4]byte]bool{}}
	m := newMon(f, "192.0.2.1")
	m.SetTargets(nil)
	rounds(m, 1)
	st := m.Status()
	if len(st) != 1 || st[0].Addr != "192.0.2.1" || !st[0].Default || !st[0].Up {
		t.Fatalf("default gateway target: %+v", st)
	}
	m.SetTargets([]string{"192.0.2.1", "198.51.100.1", "203.0.113.1"})
	st = m.Status()
	if !st[0].Up || st[0].Default || st[1].Up {
		t.Fatalf("history kept for a target that stays, new ones start unknown: %+v", st)
	}

	none := newMon(f, "")
	none.SetTargets(nil)
	if ok, why := none.Verdict(); ok || !strings.Contains(why, "no reachability target") {
		t.Fatalf("no targets: %v %s", ok, why)
	}
}

func TestParseRoute(t *testing.T) {
	const table = "Iface\tDestination\tGateway \tFlags\n" +
		"eth0\t0000A8C0\t00000000\t0001\n" +
		"eth0\t00000000\t0100A8C0\t0003\n"
	ip, err := parseRoute(strings.NewReader(table))
	if err != nil || ip.String() != "192.168.0.1" {
		t.Fatalf("parseRoute = %v, %v", ip, err)
	}
	if _, err := parseRoute(strings.NewReader("Iface\tDestination\tGateway\n")); err == nil {
		t.Fatal("no default route must be an error")
	}
}

func TestRound_FindsAGatewayThatAppearsLater(t *testing.T) {
	f := &fakeNet{down: map[[4]byte]bool{}}
	m := newMon(f, "")
	m.SetTargets(nil)
	if len(m.Status()) != 0 {
		t.Fatal("no gateway yet")
	}
	m.gateway = func() (netip.Addr, error) { return netip.MustParseAddr("192.0.2.1"), nil }
	rounds(m, 1)
	if st := m.Status(); len(st) != 1 || !st[0].Default || !st[0].Up {
		t.Fatalf("gateway picked up on the next round: %+v", st)
	}
}

func TestRound_LogsEachUpDownChangeOnce(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := &fakeNet{down: map[[4]byte]bool{}}
	m := newMon(f, "")
	m.SetTargets([]string{"10.0.0.1"})
	rounds(m, 3)
	f.set("10.0.0.1", true)
	rounds(m, 6)
	f.set("10.0.0.1", false)
	rounds(m, 6)
	out := buf.String()
	if strings.Count(out, "[REACH:UP] target 10.0.0.1") != 2 || strings.Count(out, "[REACH:DOWN] target 10.0.0.1") != 1 {
		t.Fatalf("want up, down, up once each:\n%s", out)
	}
	if !strings.Contains(out, "2 of the last 5 pings answered, last error: no answer") {
		t.Fatalf("down line lacks the reason:\n%s", out)
	}
}
