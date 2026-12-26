// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"dnshived/internal/notify"
)

func (r *notifyRig) advance() {
	r.now = r.now.Add(time.Minute)
	r.deps.tick()
}

func (r *notifyRig) count(dest, text string) (n int) {
	for _, m := range r.sent {
		if m.dest == dest && strings.Contains(m.subject+m.body, text) {
			n++
		}
	}
	return n
}

func TestNotifyConditions_RogueSentOnceAndCleared(t *testing.T) {
	r := newNotifyRig(t, notifySettings(), "core-1")
	r.rows[0].Status.ForeignDHCP = []nodeForeignDHCP{{Scope: "lan", Server: "192.0.2.9"}}
	r.advance()
	if len(r.sent) != 0 {
		t.Fatalf("sent on the first sight: %+v", r.sent)
	}
	r.advance()
	r.advance()
	if r.count("b", "192.0.2.9") != 1 {
		t.Fatalf("want one rogue alert: %+v", r.sent)
	}
	r.rows[0].Status.ForeignDHCP = nil
	r.rows[2].FetchError = "down"
	r.sent = nil
	r.advance()
	if r.count("b", "Solved: An unknown device") != 0 {
		t.Fatalf("cleared while a core is silent: %+v", r.sent)
	}
	r.rows[2].FetchError = ""
	r.deps.settings = func() notify.Settings {
		s := notifySettings()
		s.Matrix["5"] = []string{"b"}
		return s
	}
	r.advance()
	if r.count("b", "Solved: An unknown device") != 1 {
		t.Fatalf("want one cleared message: %+v", r.sent)
	}
}

func TestNotifyConditions_UnansweredIgnoredOnTheServingCore(t *testing.T) {
	rows := []statusRow{{Node: NodeConfig{Name: "core-1"}, Status: nodeStatus{DHCPUnanswered: []string{"a", "b"}, Serving: []string{"a"}, StoreProblems: map[string][]string{"dns": {"behind"}}}}}
	got := conditions(rows, map[string]string{"probe": "timeout"})
	for _, k := range []string{"DHCP:UNANSWERED|b", "STORE:PROBLEM|core-1|dns", "PROBEHOST:UNREACHABLE|probe"} {
		if got[k] == "" {
			t.Errorf("missing %s: %v", k, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("got %v", got)
	}
}

func TestNotifyProbeEventsAndMutedCategory(t *testing.T) {
	s := notifySettings()
	s.Muted = map[string][]string{"a": {string(notify.CategorySecurity)}}
	s.Matrix["3"] = []string{"a", "b"}
	r := newNotifyRig(t, s, "core-1")
	r.deps.probes = func() []NodeConfig { return []NodeConfig{{Name: "fast"}, {Name: "slow"}} }
	r.advance()
	r.evs["fast"] = []event{{Timestamp: r.now.Add(time.Hour), Level: "WARNING", Prefix: "PROBE:DHCP_FAIL", Message: "lan: ROGUE DHCP: unrecognized server"}}
	r.advance()
	if r.count("b", "unknown device") != 1 || r.count("a", "unknown device") != 0 {
		t.Fatalf("rogue must reach only the destination that wants security: %+v", r.sent)
	}
	r.evs["slow"] = []event{{Timestamp: r.now.Add(30 * time.Second), Level: "WARNING", Prefix: "PROBE:DNS_FAIL", Message: "lan: no answer"}}
	r.sent = nil
	r.advance()
	if r.count("a", "Names are not found") != 1 || r.count("b", "unknown device") != 0 {
		t.Fatalf("a fast probe clock hid another probe, or an event was repeated: %+v", r.sent)
	}
}

func TestNotifyDeadProbeHost(t *testing.T) {
	r := newNotifyRig(t, notifySettings(), "core-1")
	r.deps.probes = func() []NodeConfig { return []NodeConfig{{Name: "probe-x", Addr: "192.0.2.50"}} }
	r.deps.events = func(n NodeConfig) ([]event, error) {
		if n.Name == "probe-x" {
			return nil, errors.New("timeout")
		}
		return nil, nil
	}
	s := notifySettings()
	s.Matrix["4"] = []string{"b"}
	r.deps.settings = func() notify.Settings { return s }
	r.advance()
	r.advance()
	if r.count("b", "probe-x") != 1 {
		t.Fatalf("want one alert: %+v", r.sent)
	}
}

func TestHandleNotifyPost_Categories(t *testing.T) {
	store, usersFile := newTestStore(t, "admin", "correct-horse", "admin")
	cfg := &WebConfig{UsersFile: usersFile}
	repl := testRepl(store, cfg)
	postNotify(t, store, repl, cfg, url.Values{"action": {"add"}, "name": {"Ops"}, "kind": {"email"}, "address": {"ops@example.org"}})
	id := store.NotifySettings().Destinations[0].ID

	form := url.Values{"action": {"save_matrix"}, "categories": {"1"}}
	for _, c := range notify.Categories {
		if c != notify.CategorySystem {
			form.Set("c_"+string(c)+"_"+id, "on")
		}
	}
	rec := postNotify(t, store, repl, cfg, form)
	if got := store.NotifySettings().Muted[id]; len(got) != 1 || got[0] != string(notify.CategorySystem) {
		t.Fatalf("muted: %v", got)
	}
	for _, c := range notify.Categories {
		if !strings.Contains(rec.Body.String(), `name="c_`+string(c)+`_`+id+`"`) {
			t.Errorf("page has no box the handler reads for %s", c)
		}
	}
	postNotify(t, store, repl, cfg, url.Values{"action": {"save_matrix"}})
	if got := store.NotifySettings().Muted[id]; len(got) != 1 {
		t.Errorf("an old form changed the categories: %v", got)
	}
}
