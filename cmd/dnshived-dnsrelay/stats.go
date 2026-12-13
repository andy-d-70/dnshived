// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// vlanCounters are one served interface's counters, kept across reloads.
type vlanCounters struct {
	queries, rateLimited, waitingLimited atomic.Uint64
}

var vlanStats sync.Map // interface name -> *vlanCounters

func countersFor(name string) *vlanCounters {
	v, _ := vlanStats.LoadOrStore(name, new(vlanCounters))
	return v.(*vlanCounters)
}

// vlanStat is one interface's line in the stats file.
type vlanStat struct {
	Queries        uint64 `json:"queries"`
	RateLimited    uint64 `json:"rate_limited"`
	WaitingLimited uint64 `json:"waiting_limited"`
	Waiting        int64  `json:"waiting"` // queries at the resolver now
}

func vlanSnapshot() map[string]vlanStat {
	out := map[string]vlanStat{}
	vlanStats.Range(func(k, v any) bool {
		name, _ := k.(string)
		c, ok := v.(*vlanCounters)
		if ok && c.queries.Load()+c.rateLimited.Load() > 0 {
			out[name] = vlanStat{c.queries.Load(), c.rateLimited.Load(), c.waitingLimited.Load(), ifaceForwards(name).Load()}
		}
		return true
	})
	return out
}

// upstreamStat is one resolver's line in the stats file.
type upstreamStat struct {
	Server   string  `json:"server"`
	Queries  uint64  `json:"queries"`
	Failures uint64  `json:"failures"`
	AvgMS    float64 `json:"avg_ms"` // of the answered queries
	Silent   bool    `json:"silent"` // it stopped answering and is asked last
}

func (p *upstreamPool) count(took time.Duration, err error) {
	p.queries.Add(1)
	if err != nil {
		p.failures.Add(1)
		return
	}
	p.answeredMicros.Add(uint64(took.Microseconds()))
}

func upstreamSnapshot() []upstreamStat {
	out := []upstreamStat{}
	for _, p := range allPools() {
		st := upstreamStat{Server: strings.TrimSuffix(p.key(), "@"), Queries: p.queries.Load(), Failures: p.failures.Load(), Silent: p.silent.Load() >= silentAfter}
		if answered := st.Queries - min(st.Failures, st.Queries); answered > 0 {
			st.AvgMS = float64(p.answeredMicros.Load()/answered) / 1000
		}
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b upstreamStat) int { return strings.Compare(a.Server, b.Server) })
	return out
}
