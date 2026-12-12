// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"cmp"
	"fmt"
	"log"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultFloodPerLease     = 4
	defaultFloodBurst        = 10
	defaultFloodFloorPerHour = 60
	defaultFloodSuspect      = 3
	defaultFloodHeavy        = 20
	defaultFloodLease        = 12 * time.Hour

	minFloodWindow   = 5 * time.Minute
	maxFloodWindow   = time.Hour
	maxFloodClients  = 1024
	maxFloodBackoff  = 24 * time.Hour
	floodTopN        = 10
	floodMinDistinct = 20
)

type floodLevel uint8

const (
	floodCalm floodLevel = iota
	floodSuspect
	floodHeavy
)

func (l floodLevel) String() string {
	switch l {
	case floodHeavy:
		return "heavy"
	case floodSuspect:
		return "suspicious"
	}
	return "calm"
}

type floodParams struct {
	lease                                         time.Duration
	pool                                          int
	perLease, burst, floorPerHour, suspect, heavy int
}

func floodParamsFor(cfg Config, ci ClientInterfaceConfig) floodParams {
	p := floodParams{
		lease:        time.Duration(ci.LeaseSecs) * time.Second,
		pool:         ci.PoolSize,
		perLease:     cmp.Or(cfg.FloodPerLease, defaultFloodPerLease),
		burst:        cmp.Or(cfg.FloodBurst, defaultFloodBurst),
		floorPerHour: cmp.Or(cfg.FloodFloorPerHour, defaultFloodFloorPerHour),
		suspect:      cmp.Or(cfg.FloodSuspect, defaultFloodSuspect),
		heavy:        cmp.Or(cfg.FloodHeavy, defaultFloodHeavy),
	}
	if p.lease <= 0 && ci.Serve != nil {
		p.lease = time.Duration(ci.Serve.LeaseTime)
	}
	if p.lease <= 0 {
		p.lease = defaultFloodLease
	}
	return p
}

func (p floodParams) window() time.Duration {
	return min(max(p.lease/12, minFloodWindow), maxFloodWindow)
}

// budget is the number of requests a normal client may send in one window.
func (p floodParams) budget() uint64 {
	w := p.window()
	perLease := float64(p.perLease) * float64(w) / float64(p.lease)
	floor := float64(p.floorPerHour) * w.Hours()
	return uint64(p.burst) + uint64(math.Ceil(max(perLease, floor)))
}

// distinctLimit is the number of different clients in one window above which the VLAN is reported (0 = off).
func (p floodParams) distinctLimit() int {
	if p.pool <= 0 {
		return 0
	}
	return max(floodMinDistinct, p.pool+p.pool/10)
}

func (p floodParams) firstBackoff() time.Duration {
	return min(max(time.Hour, p.lease), maxFloodBackoff)
}

type floodClient struct {
	count      uint32
	overPrev   bool
	level      floodLevel
	lastCount  uint32
	nextReport time.Time
	backoff    time.Duration
}

// floodTracker counts requests per client and window on one VLAN and decides at each window's end whom to
// report. Safe for concurrent use.
type floodTracker struct {
	mu          sync.Mutex
	p           floodParams
	start       time.Time
	clients     map[[6]byte]*floodClient
	distinct    int
	untracked   uint64
	pruned      uint64
	lastPrune   time.Time
	reports     uint64
	vlanOver    bool
	vlanAlarm   bool
	vlanNext    time.Time
	vlanBackoff time.Duration
	lastDist    int
	offenders   []FloodClient
}

func newFloodTracker(p floodParams) *floodTracker {
	return &floodTracker{p: p, clients: map[[6]byte]*floodClient{}}
}

func (f *floodTracker) setParams(p floodParams) {
	f.mu.Lock()
	f.p = p
	f.mu.Unlock()
}

func (f *floodTracker) record(now time.Time, mac [6]byte) {
	f.mu.Lock()
	if c, ok := f.clients[mac]; ok {
		if c.count == 0 {
			f.distinct++
		}
		if c.count < math.MaxUint32 {
			c.count++
		}
		f.mu.Unlock()
		return
	}
	if f.start.IsZero() {
		f.start = now
	}
	f.distinct++
	if len(f.clients) >= maxFloodClients && now.Sub(f.lastPrune) >= clientEvictEvery {
		f.lastPrune = now
		f.pruneCalm()
	}
	if len(f.clients) >= maxFloodClients {
		f.untracked++
	} else {
		f.clients[mac] = &floodClient{count: 1}
	}
	f.mu.Unlock()
}

// pruneCalm drops clients that sent one request this window and carry no report state.
func (f *floodTracker) pruneCalm() {
	for mac, c := range f.clients {
		if c.count <= 1 && !c.overPrev && c.backoff == 0 {
			delete(f.clients, mac)
			f.pruned++
		}
	}
}

// floodReport is what one window's end found on one VLAN.
type floodReport struct {
	window   time.Duration
	budget   uint64
	clients  []FloodClient
	more     int
	distinct int
	vlan     bool
}

// roll closes the window if it is over and returns what has to be reported (nil = nothing).
func (f *floodTracker) roll(now time.Time) *floodReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.p.window()
	if f.start.IsZero() || now.Sub(f.start) < w {
		return nil
	}
	b := f.p.budget()
	suspect, heavy := b*uint64(f.p.suspect), b*uint64(f.p.heavy)
	var flagged []FloodClient
	var offenders []FloodClient
	for mac, c := range f.clients {
		n := uint64(c.count)
		c.level = floodCalm
		switch {
		case n > heavy:
			c.level = floodHeavy
		case n > suspect:
			c.level = floodSuspect
		}
		if c.level != floodCalm {
			fc := FloodClient{MAC: net.HardwareAddr(mac[:]).String(), Count: c.count, Level: c.level.String()}
			offenders = append(offenders, fc)
			if (c.level == floodHeavy || c.overPrev) && !now.Before(c.nextReport) {
				flagged = append(flagged, fc)
				if c.backoff == 0 {
					c.backoff = f.p.firstBackoff()
				} else {
					c.backoff = min(2*c.backoff, maxFloodBackoff)
				}
				c.nextReport = now.Add(c.backoff)
			}
		}
		c.overPrev = c.level != floodCalm
		c.lastCount, c.count = c.count, 0
		if !c.overPrev && !now.Before(c.nextReport) {
			delete(f.clients, mac)
		}
	}
	byCount := func(a, b FloodClient) int { return cmp.Compare(b.Count, a.Count) }
	slices.SortFunc(offenders, byCount)
	slices.SortFunc(flagged, byCount)
	f.offenders = offenders[:min(len(offenders), floodTopN)]

	rep := &floodReport{window: w, budget: b, distinct: f.distinct}
	if limit := f.p.distinctLimit(); limit > 0 && f.distinct > limit {
		f.vlanAlarm = true
		if f.vlanOver && !now.Before(f.vlanNext) {
			rep.vlan = true
			if f.vlanBackoff == 0 {
				f.vlanBackoff = f.p.firstBackoff()
			} else {
				f.vlanBackoff = min(2*f.vlanBackoff, maxFloodBackoff)
			}
			f.vlanNext = now.Add(f.vlanBackoff)
		}
		f.vlanOver = true
	} else {
		f.vlanAlarm, f.vlanOver = false, false
		if !now.Before(f.vlanNext) {
			f.vlanBackoff = 0
		}
	}
	f.lastDist, f.distinct, f.start = f.distinct, 0, now
	if len(flagged) == 0 && !rep.vlan {
		return nil
	}
	f.reports++
	rep.clients = flagged[:min(len(flagged), floodTopN)]
	rep.more = len(flagged) - len(rep.clients)
	return rep
}

// FloodClient is one client over its budget in the last window.
type FloodClient struct {
	MAC   string `json:"mac"`
	Count uint32 `json:"count"`
	Level string `json:"level"`
}

// FloodSnapshot is a VLAN's flood detection state for the relay status.
type FloodSnapshot struct {
	WindowS   int64         `json:"window_s"`
	Budget    uint64        `json:"budget"`
	Clients   []FloodClient `json:"clients,omitempty"`
	Reports   uint64        `json:"reports"`
	Distinct  int           `json:"distinct_last_window"`
	VLANAlarm bool          `json:"vlan_alarm"`
	Tracked   int           `json:"tracked"`
	Untracked uint64        `json:"untracked"`
	Pruned    uint64        `json:"pruned"`
}

func (f *floodTracker) snapshot() *FloodSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &FloodSnapshot{
		WindowS: int64(f.p.window() / time.Second), Budget: f.p.budget(), Clients: slices.Clone(f.offenders),
		Reports: f.reports, Distinct: f.lastDist, VLANAlarm: f.vlanAlarm, Tracked: len(f.clients),
		Untracked: f.untracked, Pruned: f.pruned,
	}
}

// recordFlood counts one request of a client on the serving core.
func (r *Relay) recordFlood(ci *clientInterface, packet []byte, now time.Time) {
	if ci.flood == nil || !ci.floodActive.Load() {
		return
	}
	ci.flood.record(now, extractCHAddr(packet))
}

func (r *Relay) sweepFloods(now time.Time) {
	r.cifMu.Lock()
	cifs := append([]*clientInterface(nil), r.clientIfaces...)
	r.cifMu.Unlock()
	for _, cif := range cifs {
		if cif.flood == nil {
			continue
		}
		if rep := cif.flood.roll(now); rep != nil {
			logFlood(cif, rep)
		}
	}
}

func logFlood(ci *clientInterface, rep *floodReport) {
	if len(rep.clients) > 0 {
		parts := make([]string, len(rep.clients))
		for i, c := range rep.clients {
			parts[i] = fmt.Sprintf("%s %d (%s)", c.MAC, c.Count, c.Level)
		}
		more := ""
		if rep.more > 0 {
			more = fmt.Sprintf(" and %d more", rep.more)
		}
		log.Printf("[RELAY] [FLOOD] WARNING scope %s on %s: %d client(s) sent far more requests than their lease needs (window %s, normal up to %d): %s%s",
			ci.scope, ci.name, len(rep.clients)+rep.more, rep.window, rep.budget, strings.Join(parts, ", "), more)
	}
	if rep.vlan {
		log.Printf("[RELAY] [FLOOD] WARNING scope %s on %s: %d different clients in %s, more than the pool has addresses; possibly a flood with changing MAC addresses",
			ci.scope, ci.name, rep.distinct, rep.window)
	}
}
