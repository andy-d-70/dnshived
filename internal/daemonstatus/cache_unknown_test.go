// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package daemonstatus

import (
	"testing"
	"time"
)

// A systemd too busy to answer says nothing about the units: it must not read as "stopped".
func TestCache_UnansweredQueryKeepsTheLastAnswer(t *testing.T) {
	answer := true
	queries := 0
	c := NewCacheForTest(func([]string) map[string]Status {
		queries++
		if !answer {
			return map[string]Status{"a.service": {Unit: "a.service", Error: "systemctl show: signal: killed"}}
		}
		return map[string]Status{"a.service": {Unit: "a.service", ActiveState: "active", PID: 7}}
	})
	if st := c.Get("a.service"); st.ActiveState != "active" {
		t.Fatalf("first answer: %+v", st)
	}
	answer = false
	c.Invalidate()
	for range 3 {
		if st := c.Get("a.service"); st.ActiveState != "active" || st.PID != 7 || st.Error != "" {
			t.Fatalf("after an unanswered query: %+v", st)
		}
	}
	if queries != 2 {
		t.Errorf("%d queries: a failed one must not be repeated for every unit asked about", queries)
	}
	answer = true
	c.Invalidate()
	if st := c.Get("a.service"); st.ActiveState != "active" || queries != 3 {
		t.Errorf("answering again: %+v after %d queries", st, queries)
	}
}

func TestCache_NeverAnsweredIsUnknown(t *testing.T) {
	c := NewCache(time.Hour, "a.service")
	c.query = func([]string) map[string]Status {
		return map[string]Status{"a.service": {Unit: "a.service", Error: "systemctl show: signal: killed"}}
	}
	for _, unit := range []string{"a.service", "not-asked-for.service"} {
		if st := c.Get(unit); st.Error == "" || st.ActiveState != "" {
			t.Errorf("%s: %+v, want an unknown state carrying the error", unit, st)
		}
	}
}
