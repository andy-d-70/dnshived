// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"slices"
	"sort"
	"strings"
	"time"

	"dnshived/internal/notify"
)

// conditions are problems read from the current state rather than from an event. Each key starts with the
// event kind it is reported as, followed by "|".
func conditions(rows []statusRow, deadProbes map[string]string) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		if r.FetchError != "" {
			continue
		}
		for _, f := range r.Status.ForeignDHCP {
			out["DHCP:ROGUE|"+f.Scope+"|"+f.Server] = "ROGUE DHCP: server " + f.Server + ", not part of the cluster, answers on scope " + f.Scope
		}
		for _, scope := range r.Status.DHCPUnanswered {
			// A core that took the scope over keeps the old alarm until it hears an answer.
			if !slices.Contains(r.Status.Serving, scope) {
				out["DHCP:UNANSWERED|"+scope] = scope + ": DHCP requests are not answered"
			}
		}
		for store, problems := range r.Status.StoreProblems {
			out["STORE:PROBLEM|"+r.Node.Name+"|"+store] = r.Node.Name + ", " + store + ": " + strings.Join(problems, "; ")
		}
	}
	for name, why := range deadProbes {
		out["PROBEHOST:UNREACHABLE|"+name] = name + ": " + why
	}
	return out
}

func conditionKind(key string) string {
	kind, _, _ := strings.Cut(key, "|")
	return kind
}

// checkConditions reports a condition once it was seen on two ticks, and once more when it is gone. Nothing is
// called gone while a core does not answer, because its conditions are unknown then.
func (d notifyDeps) checkConditions(s notify.Settings, rows []statusRow, deadProbes map[string]string, st *notifyState, now time.Time) bool {
	cur := conditions(rows, deadProbes)
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	allAnswer := !slices.ContainsFunc(rows, func(r statusRow) bool { return r.FetchError != "" })
	var fresh []notify.Event
	var active, gone []string
	for _, k := range keys {
		switch {
		case slices.Contains(st.Active, k):
			active = append(active, k)
		case slices.Contains(st.Seen, k):
			active = append(active, k)
			fresh = append(fresh, notify.Event{Time: now, Level: "WARNING", Prefix: conditionKind(k), Message: cur[k]})
		}
	}
	for _, k := range st.Active {
		if _, still := cur[k]; still {
			continue
		}
		if allAnswer {
			gone = append(gone, k)
		} else {
			active = append(active, k)
		}
	}
	sort.Strings(active)

	if len(fresh) > 0 {
		d.sendAlerts(s, fresh)
	}
	for _, k := range gone {
		m := clearedMessage(k, d.cluster, d.link(), now, d.loc)
		d.deliverAlarm(s, "recover", s.Wanting(s.Route(notify.Info), notify.CategoryOf(conditionKind(k))), m)
	}
	changed := !slices.Equal(keys, st.Seen) || !slices.Equal(active, st.Active)
	st.Seen, st.Active = keys, active
	return changed
}

func clearedMessage(key, cluster, link string, now time.Time, loc *time.Location) notify.Message {
	parts := strings.Split(key, "|")
	where := "the whole cluster"
	switch {
	case len(parts) < 2:
	case parts[0] == "STORE:PROBLEM":
		where = "server " + parts[1]
	case parts[0] == "PROBEHOST:UNREACHABLE":
		where = "test station " + parts[1]
	case parts[0] == "DHCP:ROGUE" && len(parts) > 2:
		where = "network " + parts[1] + ", device " + parts[2]
	default:
		where = "network " + parts[1]
	}
	return notify.Solved(cluster, link, notify.What(parts[0]), where, now, loc)
}

// probeEvents reads each probe host's events after its mark, or after since; dead holds the hosts that could
// not be read.
func (d notifyDeps) probeEvents(since time.Time, marks map[string]time.Time) (out []notify.Event, dead map[string]string) {
	dead = map[string]string{}
	if d.probes == nil {
		return nil, dead
	}
	for _, res := range fetchAllNodes(d.probes(), d.events) {
		p := res.Node
		if res.Err != nil {
			dead[p.Name] = res.Err.Error()
			continue
		}
		after := since
		if mark := marks[p.Name]; mark.After(after) {
			after = mark
		}
		for _, e := range res.Value {
			if !e.Timestamp.After(after) {
				continue
			}
			prefix := e.Prefix
			if strings.HasSuffix(prefix, "_FAIL") && strings.Contains(e.Message, "ROGUE DHCP") {
				prefix = "PROBE:ROGUE"
			}
			out = append(out, notify.Event{Time: e.Timestamp, Level: e.Level, Prefix: prefix, Message: e.Message, Node: p.Name})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, dead
}
