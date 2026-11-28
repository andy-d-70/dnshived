// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"net"
	"testing"
	"time"
)

func floodTestParams(lease time.Duration, pool int) floodParams {
	return floodParamsFor(Config{}, ClientInterfaceConfig{LeaseSecs: int(lease / time.Second), PoolSize: pool})
}

func TestFloodParams_ScaleWithLease(t *testing.T) {
	for _, tc := range []struct {
		lease  time.Duration
		window time.Duration
		budget uint64
	}{
		{2 * time.Minute, 5 * time.Minute, 20},
		{5 * time.Minute, 5 * time.Minute, 15},
		{time.Hour, 5 * time.Minute, 15},
		{12 * time.Hour, time.Hour, 70},
		{7 * 24 * time.Hour, time.Hour, 70},
	} {
		p := floodTestParams(tc.lease, 0)
		if p.window() != tc.window || p.budget() != tc.budget {
			t.Errorf("lease %s: window %s budget %d, want %s %d", tc.lease, p.window(), p.budget(), tc.window, tc.budget)
		}
	}
	if p := floodParamsFor(Config{}, ClientInterfaceConfig{}); p.lease != defaultFloodLease {
		t.Fatalf("unknown lease time falls back to %s, got %s", defaultFloodLease, p.lease)
	}
}

func macString(m [6]byte) string { return net.HardwareAddr(m[:]).String() }

func mac(i int) [6]byte { return [6]byte{0x02, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)} }

func send(f *floodTracker, now time.Time, m [6]byte, n int) {
	for range n {
		f.record(now, m)
	}
}

func TestFlood_CalmBurstAndSuspect(t *testing.T) {
	p := floodTestParams(12*time.Hour, 0)
	f := newFloodTracker(p)
	t0 := time.Unix(1_000_000, 0)
	w, b := p.window(), int(p.budget())
	send(f, t0, mac(1), b)
	send(f, t0, mac(2), 3*b+1)
	if rep := f.roll(t0.Add(w - time.Second)); rep != nil {
		t.Fatal("nothing is decided inside a window")
	}
	if rep := f.roll(t0.Add(w)); rep != nil {
		t.Fatalf("one suspicious window alone is not reported: %+v", rep)
	}
	if s := f.snapshot(); len(s.Clients) != 1 || s.Clients[0].Level != "suspicious" {
		t.Fatalf("the status lists the suspicious client: %+v", s.Clients)
	}
	send(f, t0.Add(w), mac(1), b)
	send(f, t0.Add(w), mac(2), 3*b+1)
	rep := f.roll(t0.Add(2 * w))
	if rep == nil || len(rep.clients) != 1 || rep.clients[0].MAC != macString(mac(2)) {
		t.Fatalf("two suspicious windows in a row are reported, the calm client is not: %+v", rep)
	}
}

func TestFlood_HeavyAndBackoff(t *testing.T) {
	p := floodTestParams(12*time.Hour, 0)
	f := newFloodTracker(p)
	t0 := time.Unix(1_000_000, 0)
	w, heavy := p.window(), 20*int(p.budget())+1
	now := t0
	var reported []time.Time
	for range 40 {
		send(f, now, mac(9), heavy)
		now = now.Add(w)
		if rep := f.roll(now); rep != nil {
			if rep.clients[0].Level != "heavy" {
				t.Fatalf("level %s", rep.clients[0].Level)
			}
			reported = append(reported, now)
		}
	}
	if len(reported) < 3 || reported[0] != t0.Add(w) {
		t.Fatalf("a heavy flood is reported after its first window and again later: %v", reported)
	}
	for i := 2; i < len(reported); i++ {
		if reported[i].Sub(reported[i-1]) < reported[i-1].Sub(reported[i-2]) {
			t.Fatalf("repeat reports must not come faster: %v", reported)
		}
	}
	if gap := reported[1].Sub(reported[0]); gap < 12*time.Hour {
		t.Fatalf("first repeat after the lease time at the earliest, got %s", gap)
	}
	if s := f.snapshot(); s.Reports != uint64(len(reported)) {
		t.Fatalf("reports %d", s.Reports)
	}
}

func TestFlood_VLANDistinctClients(t *testing.T) {
	p := floodTestParams(12*time.Hour, 100)
	f := newFloodTracker(p)
	t0 := time.Unix(1_000_000, 0)
	w := p.window()
	for win := range 3 {
		for i := range 100 {
			f.record(t0.Add(time.Duration(win)*w), mac(i))
		}
		if rep := f.roll(t0.Add(time.Duration(win+1) * w)); rep != nil {
			t.Fatalf("a full pool of normal clients is not a flood: %+v", rep)
		}
	}
	base := t0.Add(3 * w)
	var rep *floodReport
	for win := range 2 {
		for i := range 500 {
			f.record(base.Add(time.Duration(win)*w), mac(1000+win*1000+i))
		}
		rep = f.roll(base.Add(time.Duration(win+1) * w))
		if win == 0 && rep != nil {
			t.Fatal("one window of many clients alone is not reported")
		}
	}
	if rep == nil || !rep.vlan || rep.distinct != 500 {
		t.Fatalf("changing MACs over two windows are reported per VLAN: %+v", rep)
	}
}

func TestFlood_TableBounded(t *testing.T) {
	f := newFloodTracker(floodTestParams(12*time.Hour, 0))
	t0 := time.Unix(1_000_000, 0)
	for i := range 3000 {
		f.record(t0, mac(i))
		f.record(t0, mac(i))
	}
	s := f.snapshot()
	if s.Tracked > maxFloodClients || s.Untracked == 0 {
		t.Fatalf("tracked %d (max %d), untracked %d", s.Tracked, maxFloodClients, s.Untracked)
	}
	f2 := newFloodTracker(floodTestParams(12*time.Hour, 0))
	for i := range 3000 {
		f2.record(t0, mac(i))
	}
	first := f2.snapshot()
	if first.Tracked > maxFloodClients || first.Pruned == 0 {
		t.Fatalf("clients with one request make room: tracked %d pruned %d", first.Tracked, first.Pruned)
	}
	if first.Pruned > 2*maxFloodClients {
		t.Fatalf("the table is cleaned at most once per second, not per new client: pruned %d", first.Pruned)
	}
	f2.record(t0.Add(time.Second), mac(5000))
	if s := f2.snapshot(); s.Pruned == first.Pruned {
		t.Fatal("a second later the table is cleaned again")
	}
}

func TestRelay_FloodCountsOnServingCoreOnly(t *testing.T) {
	r, _, ci, _ := newLocalRelay(t, t.TempDir(), nil)
	pkt := clientPacket(t, 1, nil)
	from := &net.UDPAddr{IP: net.IPv4zero, Port: 68}
	r.handleClientRequest(ci, append([]byte(nil), pkt...), from)
	if n := len(ci.flood.clients); n != 1 {
		t.Fatalf("the serving core counts the client: %d", n)
	}
	r.gates.revoke(ci.gate.name, "test", time.Now())
	r.handleClientRequest(ci, append([]byte(nil), pkt...), from)
	if c := ci.flood.clients[extractCHAddr(pkt)]; c.count != 1 {
		t.Fatalf("a core whose gate is closed does not count: %d", c.count)
	}
	ci.floodActive.Store(false)
	r.recordFlood(ci, pkt, time.Now())
	if c := ci.flood.clients[extractCHAddr(pkt)]; c.count != 1 {
		t.Fatal("flood_off stops counting")
	}
}

func TestConfig_FloodValidated(t *testing.T) {
	cfg := Config{ServerAddr: "127.0.0.21:67", FloodHeavy: -1, ClientInterfaces: []ClientInterfaceConfig{{Name: "ens19.42", GIAddr: "192.168.10.22", Scope: "office"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a negative flood setting must be refused")
	}
}
