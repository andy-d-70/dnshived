// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"dnshived/internal/addrprobe"
)

func TestNetProber_UnknownMethod(t *testing.T) {
	if _, err := (NetProber{}).Probe(context.Background(), "smoke", "", [4]byte{}); err == nil {
		t.Fatal("an unknown method must be an error")
	}
}

func TestScope_validateProbe(t *testing.T) {
	base := func() Scope {
		return Scope{Name: "s", Subnet: netip.MustParsePrefix("10.1.0.0/24"),
			RangeStart: netip.MustParseAddr("10.1.0.10"), RangeEnd: netip.MustParseAddr("10.1.0.20"),
			ServerID: netip.MustParseAddr("10.1.0.1")}
	}
	tests := []struct {
		name   string
		mutate func(s *Scope)
		ok     bool
	}{
		{name: "automatic", mutate: func(*Scope) {}, ok: true},
		{name: "icmp without interface", mutate: func(s *Scope) { s.Probe = ProbeICMP }, ok: true},
		{name: "arp needs an interface", mutate: func(s *Scope) { s.Probe = ProbeARP }},
		{name: "arp with interface", mutate: func(s *Scope) { s.Probe, s.Interface = ProbeARP, "eth1" }, ok: true},
		{name: "both needs an interface", mutate: func(s *Scope) { s.Probe = ProbeBoth }},
		{name: "both with interface", mutate: func(s *Scope) { s.Probe, s.Interface = ProbeBoth, "eth1" }, ok: true},
		{name: "unknown method", mutate: func(s *Scope) { s.Probe = "ping" }},
		{name: "exempt MAC and client id", mutate: func(s *Scope) { s.ProbeExempt = []string{"AA:BB:CC:DD:EE:FF", "01aabb"} }, ok: true},
		{name: "exempt garbage", mutate: func(s *Scope) { s.ProbeExempt = []string{"not-a-key"} }},
		{name: "reservation probe unknown", mutate: func(s *Scope) {
			s.Reservations = []Reservation{{MAC: "aa:bb:cc:dd:ee:ff", IP: netip.MustParseAddr("10.1.0.5"), Probe: "x"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Scopes: []Scope{base()}}
			tt.mutate(&c.Scopes[0])
			err := c.Validate()
			if tt.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrConfig) {
				t.Fatalf("err = %v, want ErrConfig", err)
			}
			if tt.ok {
				if err := c.Validate(); err != nil {
					t.Fatalf("a second Validate must accept the same config: %v", err)
				}
			}
		})
	}
}

func TestNetProber_ICMPLoopback(t *testing.T) {
	inUse, err := (NetProber{}).Probe(context.Background(), ProbeICMP, "", [4]byte{127, 0, 0, 1})
	if err != nil {
		t.Skipf("ICMP not available here: %v", err)
	}
	if !inUse {
		t.Fatal("127.0.0.1 answers ping and must count as in use")
	}
}

func TestNetProber_ARPNoInterface(t *testing.T) {
	if _, err := (NetProber{}).Probe(context.Background(), ProbeARP, "does-not-exist0", [4]byte{10, 0, 0, 1}); err == nil {
		t.Fatal("a missing interface is an error, never a silent 'free'")
	}
}

type fakePrivileged struct {
	inUse bool
	err   error
	delay time.Duration
	calls []string
	mu    sync.Mutex
}

func (f *fakePrivileged) Probe(ctx context.Context, method, _ string, _ [4]byte) (bool, error) {
	f.mu.Lock()
	f.calls = append(f.calls, method)
	f.mu.Unlock()
	select {
	case <-time.After(f.delay):
		return f.inUse, f.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func TestNetProber_ARPGoesToPrivileged(t *testing.T) {
	f := &fakePrivileged{inUse: true}
	inUse, err := (NetProber{Privileged: f}).Probe(context.Background(), ProbeARP, "ens19.42", [4]byte{10, 0, 0, 5})
	if err != nil || !inUse || len(f.calls) != 1 || f.calls[0] != ProbeARP {
		t.Fatalf("ARP is asked of the privileged side: %v %v %v", inUse, err, f.calls)
	}
}

func TestNetProber_BothFirstClaimWins(t *testing.T) {
	f := &fakePrivileged{inUse: true, delay: 20 * time.Millisecond}
	start := time.Now()
	inUse, err := (NetProber{Privileged: f, Timeout: 2 * time.Second}).Probe(context.Background(), ProbeBoth, "ens19.42", [4]byte{192, 0, 2, 1})
	if err != nil || !inUse || time.Since(start) > time.Second {
		t.Fatalf("an ARP claim decides without waiting for the ping timeout: %v %v after %s", inUse, err, time.Since(start))
	}
	icmpCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// With a privileged side set, a forbidden ping is passed to it and never reaches the caller.
	if _, err := addrprobe.ICMP(icmpCtx, [4]byte{127, 0, 0, 1}); errors.Is(err, addrprobe.ErrICMPNotPermitted) {
		t.Skip("no unprivileged ICMP here")
	}
	inUse, err = (NetProber{Privileged: &fakePrivileged{}, Timeout: time.Second}).Probe(context.Background(), ProbeBoth, "ens19.42", [4]byte{127, 0, 0, 1})
	if !inUse {
		t.Fatalf("a ping answer decides although ARP saw nothing: %v", err)
	}
}

func TestNetProber_BothReportsFailedCheck(t *testing.T) {
	f := &fakePrivileged{err: errors.New("helper down")}
	inUse, err := (NetProber{Privileged: f, Timeout: 100 * time.Millisecond}).Probe(context.Background(), ProbeBoth, "ens19.42", [4]byte{192, 0, 2, 1})
	if inUse || err == nil || !strings.Contains(err.Error(), "helper down") {
		t.Fatalf("a failed ARP check is reported, never hidden behind a quiet ping: %v %v", inUse, err)
	}
}

func TestEngine_AutomaticProbeIsBoth(t *testing.T) {
	for _, tc := range []struct{ iface, want string }{{"ens19.42", ProbeBoth}, {"", ProbeICMP}} {
		c := testConfig(t)
		c.Scopes[0].Interface, c.Scopes[0].Probe = tc.iface, ProbeAuto
		e, err := NewEngine(c, nil, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.byName[c.Scopes[0].Name].probe; got != tc.want {
			t.Errorf("interface %q: automatic probe = %q, want %q", tc.iface, got, tc.want)
		}
	}
}
