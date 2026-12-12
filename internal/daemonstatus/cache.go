// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package daemonstatus

import (
	"strings"
	"sync"
	"time"

	"dnshived/internal/loglevel"
)

// Cache serves unit states from one `systemctl show` over a fixed set of
// unit names and globs, refreshed at most once per maxAge. A query systemd does not answer in time says nothing about
// the units: the last answer stays in use until one arrives.
type Cache struct {
	patterns []string
	maxAge   time.Duration
	query    func([]string) map[string]Status

	mu   sync.Mutex
	at   time.Time
	data map[string]Status
	// failed is why the latest query was not answered; empty once one is.
	failed string
}

func NewCache(maxAge time.Duration, patterns ...string) *Cache {
	return &Cache{patterns: patterns, maxAge: maxAge, query: QueryMany}
}

func (c *Cache) snapshot() (data map[string]Status, failed string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at.IsZero() || time.Since(c.at) >= c.maxAge {
		res := c.query(c.patterns)
		c.at = time.Now()
		why := queryError(res)
		switch {
		case why == "":
			if c.failed != "" {
				loglevel.Infof("[UNITSTATE] systemd answers again")
			}
			c.data = res
		case c.failed == "":
			loglevel.Warnf("[UNITSTATE] no answer from systemd, using the last known unit states: %s", why)
		}
		c.failed = why
	}
	return c.data, c.failed
}

func queryError(res map[string]Status) string {
	for _, st := range res {
		if st.Error != "" {
			return st.Error
		}
	}
	return ""
}

// Get returns unit's state from the current snapshot. Before the first answer it carries the query's error.
func (c *Cache) Get(unit string) Status {
	data, failed := c.snapshot()
	if st, ok := data[unit]; ok {
		return st
	}
	if data == nil {
		return Status{Unit: unit, Error: failed}
	}
	return Status{Unit: unit}
}

// Prefixed returns every unit in the snapshot whose name starts with
// prefix (e.g. "dnshived-dnsmasq@").
func (c *Cache) Prefixed(prefix string) map[string]Status {
	data, _ := c.snapshot()
	out := make(map[string]Status)
	for unit, st := range data {
		if strings.HasPrefix(unit, prefix) {
			out[unit] = st
		}
	}
	return out
}

// Invalidate forces the next read to query systemd again; called after
// starting, stopping or reloading a unit.
func (c *Cache) Invalidate() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}

// NewCacheForTest returns a long-lived Cache backed by query instead of
// systemctl, for other packages' tests.
func NewCacheForTest(query func([]string) map[string]Status) *Cache {
	c := NewCache(time.Hour)
	c.query = query
	return c
}
