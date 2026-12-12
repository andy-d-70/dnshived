// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package reachtargets pings the cluster's external reachability targets. A core whose peers are all gone uses the
// verdict to tell "the others are dead" (it still reaches a majority of the targets) from "this core is cut off".
package reachtargets

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"dnshived/internal/loglevel"
)

const (
	MaxTargets = 5
	window     = 5
	downAfter  = 3
	Interval   = 2 * time.Second
	timeout    = time.Second
)

// Prober sends one echo request and reports whether the answer came back.
type Prober func(ctx context.Context, ip [4]byte) (bool, error)

// TargetStatus is one target's state for the status API.
type TargetStatus struct {
	Addr      string `json:"addr"`
	Up        bool   `json:"up"`
	Default   bool   `json:"default,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

type target struct {
	ip        [4]byte
	addr      string
	isDefault bool
	hist      uint8 // last results, bit 0 newest, 1 = answered
	n         int
	lastErr   string
	reported  string
}

func (t *target) up() bool {
	k := min(t.n, window)
	if k == 0 {
		return false
	}
	ok := 0
	for i := range k {
		if t.hist&(1<<i) != 0 {
			ok++
		}
	}
	return ok > 0 && k-ok < downAfter
}

// Monitor holds the targets and their recent results. All methods are safe for concurrent use.
type Monitor struct {
	probe   Prober
	gateway func() (netip.Addr, error)

	mu         sync.Mutex
	targets    []*target
	useGateway bool
}

func New(probe Prober) *Monitor {
	return &Monitor{probe: probe, gateway: DefaultGateway}
}

// Validate checks a configured target list: IPv4 host addresses, no duplicates, at most MaxTargets, an odd count.
func Validate(addrs []string) error {
	if len(addrs) == 0 {
		return nil
	}
	if len(addrs) > MaxTargets {
		return fmt.Errorf("at most %d reachability targets, got %d", MaxTargets, len(addrs))
	}
	if len(addrs)%2 == 0 {
		return fmt.Errorf("an odd number of reachability targets is needed (1, 3 or 5), got %d: an even count can tie", len(addrs))
	}
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			return fmt.Errorf("reachability target %q is not an IPv4 host address", a)
		}
		if seen[ip] {
			return fmt.Errorf("reachability target %s is listed twice", a)
		}
		seen[ip] = true
	}
	return nil
}

// SetTargets replaces the target list; results of targets that stay are kept. An empty list means the default
// gateway alone. Invalid entries are skipped (Validate refuses them before they reach a configuration).
func (m *Monitor) SetTargets(addrs []string) {
	var ips []netip.Addr
	isDefault := false
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		isDefault = true
		if gw, err := m.gateway(); err == nil {
			ips = []netip.Addr{gw}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.useGateway = isDefault
	old := map[[4]byte]*target{}
	for _, t := range m.targets {
		old[t.ip] = t
	}
	next := make([]*target, 0, len(ips))
	for _, ip := range ips {
		t, ok := old[ip.As4()]
		if !ok {
			t = &target{ip: ip.As4(), addr: ip.String()}
		}
		t.isDefault = isDefault
		next = append(next, t)
	}
	m.targets = next
}

// Run probes every target each Interval until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	tick := time.NewTicker(Interval)
	defer tick.Stop()
	for {
		m.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Round probes every target once, in parallel.
func (m *Monitor) Round(ctx context.Context) {
	m.mu.Lock()
	retryGateway := m.useGateway && len(m.targets) == 0
	m.mu.Unlock()
	if retryGateway {
		m.SetTargets(nil)
	}
	m.mu.Lock()
	ts := append([]*target(nil), m.targets...)
	m.mu.Unlock()
	type res struct {
		t   *target
		ok  bool
		err error
	}
	ch := make(chan res, len(ts))
	for _, t := range ts {
		go func() {
			c, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			ok, err := m.probe(c, t.ip)
			ch <- res{t, ok, err}
		}()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for range ts {
		r := <-ch
		r.t.hist <<= 1
		if r.ok {
			r.t.hist |= 1
			r.t.lastErr = ""
		} else if r.err != nil {
			r.t.lastErr = r.err.Error()
		} else {
			r.t.lastErr = "no answer"
		}
		r.t.n = min(r.t.n+1, window)
		r.t.report()
	}
}

// report logs a target's change between up and down once; down only after enough answers are missing to say so.
func (t *target) report() {
	st := "down"
	if t.up() {
		st = "up"
	}
	if st == t.reported || (st == "down" && t.n < downAfter) {
		return
	}
	t.reported = st
	answered := bits.OnesCount8(t.hist & (1<<min(t.n, window) - 1))
	if st == "up" {
		loglevel.Infof("[REACH:UP] target %s answers (%d of the last %d pings)", t.addr, answered, min(t.n, window))
		return
	}
	loglevel.Warnf("[REACH:DOWN] target %s does not answer: %d of the last %d pings answered, last error: %s", t.addr, answered, min(t.n, window), t.lastErr)
}

// Verdict reports whether this node reaches a majority of its targets, and why in words.
func (m *Monitor) Verdict() (ok bool, why string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.targets) == 0 {
		return false, "no reachability target (none configured and no default gateway)"
	}
	reached := 0
	var down []string
	for _, t := range m.targets {
		if t.up() {
			reached++
		} else {
			d := t.addr
			if t.lastErr != "" {
				d += " (" + t.lastErr + ")"
			}
			down = append(down, d)
		}
	}
	why = fmt.Sprintf("reaches %d of %d reachability target(s)", reached, len(m.targets))
	if len(down) > 0 {
		why += "; not reached: " + strings.Join(down, ", ")
	}
	return reached*2 > len(m.targets), why
}

// Status returns every target's state in configured order.
func (m *Monitor) Status() []TargetStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]TargetStatus, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, TargetStatus{Addr: t.addr, Up: t.up(), Default: t.isDefault, LastError: t.lastErr})
	}
	return out
}

// DefaultGateway reads the IPv4 default route's gateway from /proc/net/route.
func DefaultGateway() (netip.Addr, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, err
	}
	defer f.Close()
	return parseRoute(f)
}

func parseRoute(r io.Reader) (netip.Addr, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[1] != "00000000" || f[2] == "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		var ip [4]byte
		binary.LittleEndian.PutUint32(ip[:], binary.BigEndian.Uint32(b))
		return netip.AddrFrom4(ip), nil
	}
	if err := sc.Err(); err != nil {
		return netip.Addr{}, err
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 default route")
}
