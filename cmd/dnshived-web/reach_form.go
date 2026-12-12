// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// formReachTargets is nil when the form has no reach_targets field, so a form without it keeps the daemon's list.
func formReachTargets(f url.Values) *[]string {
	if _, ok := f["reach_targets"]; !ok {
		return nil
	}
	t := splitLines(f.Get("reach_targets"))
	if t == nil {
		t = []string{}
	}
	return &t
}

// reachSummary is one short line per core on how many targets it reaches, and a tooltip naming the targets that are
// down and why.
func reachSummary(rows []statusRow) (line, tip string) {
	type core struct{ name, part, tip string }
	var cores []core
	for _, row := range rows {
		name := row.Nickname
		if name == "" {
			name = row.Node.displayName()
		}
		if row.FetchError != "" {
			cores = append(cores, core{name, name + ": no answer", name + ": not reachable"})
			continue
		}
		if !isCoreRole(row.Status.Role) {
			continue
		}
		rt := row.Status.ReachTargets
		if rt == nil {
			cores = append(cores, core{name, name + ": -", name + ": no data (older version)"})
			continue
		}
		up := 0
		var down []string
		for _, t := range rt.Targets {
			if t.Up {
				up++
				continue
			}
			d := t.Addr
			if t.Default {
				d += " (default gateway)"
			}
			if t.LastError != "" {
				d += ": " + t.LastError
			}
			down = append(down, d)
		}
		c := core{name: name, part: fmt.Sprintf("%s: %d of %d", name, up, len(rt.Targets))}
		switch {
		case len(down) > 0:
			c.tip = name + " does not reach " + strings.Join(down, "; ")
		case len(rt.Targets) == 0:
			c.tip = name + ": no target"
		default:
			c.tip = name + " reaches every target"
		}
		if rt.Why != "" {
			c.tip += " (" + rt.Why + ")"
		}
		cores = append(cores, c)
	}
	if len(cores) == 0 {
		return "", ""
	}
	sort.SliceStable(cores, func(i, j int) bool { return cores[i].name < cores[j].name })
	parts, tips := make([]string, len(cores)), make([]string, len(cores))
	for i, c := range cores {
		parts[i], tips[i] = c.part, c.tip
	}
	if strings.Contains(parts[0], " of ") {
		parts[0] += " reached"
	}
	return strings.Join(parts, " · "), strings.Join(tips, "\n") + "\nA target counts as down after 3 of its last 5 pings are missing."
}
