// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	dashLogEvery = time.Minute
	// dashLogSlow is how many passes apart the warnings that are expensive to gather are refreshed.
	dashLogSlow = 5
	// dashLogMax bounds the lines of one pass; a fleet-wide outage has one warning per scope.
	dashLogMax = 200
)

// measures are the parts of a warning that move while the warning stays the same one.
var measures = regexp.MustCompile(`\b(?:\d+(?:\.\d+)?(?:ms|s|m|h|d))+\b|\d+(?:\.\d+)? ?%|\b(?:generation|revision|term) \d+`)

func warningKey(w string) string { return measures.ReplaceAllString(w, "#") }

type dashLogged struct {
	text  string
	since time.Time
}

// dashLog writes down every dashboard warning when it appears and when it is gone, so it can be read back after
// the page no longer shows it. It is used by one goroutine only.
type dashLog struct {
	active map[string]dashLogged
	printf func(string, ...any)
}

func (l *dashLog) note(now time.Time, warnings []string, complete bool) {
	if l.active == nil {
		l.active = map[string]dashLogged{}
	}
	cur := map[string]string{}
	for _, w := range warnings {
		cur[warningKey(w)] = w
	}
	var appeared, gone []string
	for k := range cur {
		if _, ok := l.active[k]; !ok {
			appeared = append(appeared, k)
		}
	}
	for k := range l.active {
		if _, ok := cur[k]; !ok {
			gone = append(gone, k)
		}
	}
	slices.Sort(appeared)
	slices.Sort(gone)
	unsure := ""
	if !complete {
		unsure = ", not every core answered"
	}
	for i, k := range appeared {
		l.active[k] = dashLogged{cur[k], now}
		if i < dashLogMax {
			l.printf("[DASHBOARD:WARNING] %s", oneLine(cur[k]))
		}
	}
	for i, k := range gone {
		was := l.active[k]
		delete(l.active, k)
		if i < dashLogMax {
			l.printf("[DASHBOARD:CLEARED] %s (shown for %s%s)", oneLine(was.text), now.Sub(was.since).Round(time.Second), unsure)
		}
	}
	if n := len(appeared) - dashLogMax; n > 0 {
		l.printf("[DASHBOARD:WARNING] and %d more warning(s)", n)
	}
	if n := len(gone) - dashLogMax; n > 0 {
		l.printf("[DASHBOARD:CLEARED] and %d more warning(s)", n)
	}
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// slowWarnings reads every unit's state and the whole configuration on each call.
func slowWarnings(cfg *WebConfig) []string {
	var out []string
	for _, issue := range checkDaemonHealth(cfg, nodesIncludingSelf(cfg)) {
		out = append(out, "DAEMON: "+issue)
	}
	return append(out, checkPendingCoherence(cfg)...)
}

// dashboardWarnings gathers what the overview would show as wrong. complete is false when a core did not answer.
func dashboardWarnings(cfg *WebConfig) (out []string, complete bool) {
	rows := fetchAllStatus(cfg, nodesIncludingSelf(cfg))
	tokens := fetchArbiterTokens(cfg, rows)
	complete = true
	disabled := disabledScopeSet(rows)
	serving := map[string]bool{}
	for _, row := range rows {
		if row.FetchError != "" {
			complete = false
			out = append(out, "NODE: "+row.Node.Name+" does not answer")
			continue
		}
		role := row.Status.Role
		if row.Status.State != "STABLE" && isCoreRole(role) {
			out = append(out, "NODE: "+role+" is "+row.Status.State)
		}
		for _, pw := range row.Status.PlaneWarnings {
			out = append(out, "HEALTH: "+role+": "+pw)
		}
		if isCoreRole(role) {
			for _, sc := range row.Status.Serving {
				if !disabled[sc] {
					serving[sc] = true
				}
			}
		}
	}
	out = append(out, checkCoherence(rows, tokens, selfObserverName(cfg))...)
	health := func(name, text, class string) {
		if class == "warn" || class == "crit" {
			out = append(out, "HEALTH: "+name+": "+text)
		}
	}
	text, class := interfaceHealthStatus(rows)
	health("interfaces", text, class)
	text, class, _ = trunkVerificationStatus(rows)
	health("trunks", text, class)
	text, class = arbiterQuorumStatus(rows)
	health("witness quorum", text, class)
	// Without its batch answer a probe host would be asked once per scope.
	var answering []NodeConfig
	for _, host := range cfg.ProbeHosts {
		if fetchProbeBatch(host) == nil {
			out = append(out, "PROBE: probe host "+host.Name+" does not answer")
			continue
		}
		answering = append(answering, host)
	}
	issues, _, _, _ := checkProbeHostIssuesWithCoverage(configuredScopeNames(rows), answering, tokens, ownerDaemonUptime(cfg), serving, disabled)
	for _, p := range issues {
		out = append(out, "PROBE: "+strings.Join([]string{p.Scope, p.Worker, p.DNSText, p.DHCPText, p.Detail}, " "))
	}
	return out, complete
}

// runDashboardLog keeps the log of dashboard warnings until ctx ends, whether or not anybody has the page open.
func runDashboardLog(ctx context.Context, ref *configRef) {
	l := &dashLog{printf: log.Printf}
	go func() {
		t := time.NewTicker(dashLogEvery)
		defer t.Stop()
		var slow []string
		for pass := 0; ; pass++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if pass%dashLogSlow == 0 {
					slow = slowWarnings(ref.Load())
				}
				warnings, complete := dashboardWarnings(ref.Load())
				l.note(time.Now(), append(warnings, slow...), complete)
			}
		}
	}()
}
