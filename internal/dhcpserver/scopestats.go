// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcpserver

// ScopeStats is what one scope's requests led to since the server started, and how full its pool is now.
type ScopeStats struct {
	Pool     int `json:"pool"`
	Active   int `json:"active"`  // leases that run
	Offered  int `json:"offered"` // addresses held by offers nobody took yet
	Declined int `json:"declined"`

	Discovers uint64 `json:"discovers"`
	Requests  uint64 `json:"requests"`
	Offers    uint64 `json:"offers"`
	Acks      uint64 `json:"acks"`
	Naks      uint64 `json:"naks"`
	Declines  uint64 `json:"declines"`
	Releases  uint64 `json:"releases"`
	Informs   uint64 `json:"informs"`
	Exhausted uint64 `json:"exhausted"` // no free address
	// Last is the latest reason a request got no address.
	Last string `json:"last_refusal,omitempty"`
}

type scopeCounters struct {
	discovers, requests, offers, acks, naks, declines, releases, informs, exhausted uint64
	last                                                                            string
}

func (c *scopeCounters) count(in MessageType, res Result) {
	switch in {
	case Discover:
		c.discovers++
	case Request:
		c.requests++
	case Decline:
		c.declines++
	case Release:
		c.releases++
	case Inform:
		c.informs++
	}
	switch res.Type {
	case Offer:
		c.offers++
	case Ack:
		c.acks++
	case Nak:
		c.naks++
		c.last = res.Reason
	default:
		if in == Discover && res.Probe == nil {
			c.last = res.Reason
			if res.Exhausted {
				c.exhausted++
			}
		}
	}
}

// ScopeStats returns every scope's counters and pool use. It must run where Handle runs.
func (e *Engine) ScopeStats() map[string]ScopeStats {
	ms := e.now().UnixMilli()
	out := make(map[string]ScopeStats, len(e.byName))
	for name, sc := range e.byName {
		c := sc.counters
		st := ScopeStats{Pool: int(sc.end-sc.start+1) - len(sc.excluded), Discovers: c.discovers, Requests: c.requests,
			Offers: c.offers, Acks: c.acks, Naks: c.naks, Declines: c.declines, Releases: c.releases, Informs: c.informs,
			Exhausted: c.exhausted, Last: c.last}
		for _, l := range sc.leases {
			switch {
			case !held(l, ms):
			case l.State == StateDeclined:
				st.Declined++
			default:
				st.Active++
			}
		}
		for _, o := range sc.offers {
			if o.until > ms {
				st.Offered++
			}
		}
		out[name] = st
	}
	return out
}
