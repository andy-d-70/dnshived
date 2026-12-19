// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"fmt"
	"html/template"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"dnshived/internal/config"
	"dnshived/internal/devices"
	"dnshived/internal/relayrender"
	"dnshived/internal/webauth"
)

type findingsNotice struct {
	Count  int
	Detail string
}

func newFindingsNotice(c config.Cluster) findingsNotice {
	found := relayrender.Findings(c)
	n := findingsNotice{Count: len(found)}
	left := 0
	for _, f := range found {
		if f.NotServed() {
			left++
		}
	}
	var parts []string
	if left > 0 {
		parts = append(parts, fmt.Sprintf("%d not served", left))
	}
	if other := len(found) - left; other > 0 {
		parts = append(parts, fmt.Sprintf("%d replaced or skipped", other))
	}
	n.Detail = strings.Join(parts, ", ")
	return n
}

const findingsNoticeHTML = `{{if .Count}}<div class="banner warn" title="Entries the cluster's own servers cannot use as written."><strong>{{.Count}} finding(s)</strong><span class="banner-detail">{{.Detail}}</span><span class="grow"></span><a href="/findings">Show findings</a></div>{{end}}`

type findingRow struct {
	ID, State, Class, Where, Entry, Reason, Effect string
	Correct                                        string
	CanKeep, Staged                                bool
	Confirm                                        string
}

type findingsPageData struct {
	Rows  []findingRow
	Error string
}

var findingsTmpl = template.Must(newTemplate("findings").Parse(`<!doctype html>
<title>dnshived-web — findings</title>
` + styleHTML + navHTML + `
<style>
.findings td{white-space:normal;overflow:visible;text-overflow:clip;overflow-wrap:anywhere;vertical-align:middle}
.findings .fbtn{display:inline-block;width:auto;min-height:0;margin:.1rem 0;padding:.3rem .65rem;border:1px solid var(--border);border-radius:7px;background:var(--panel);color:var(--text);font:inherit;font-weight:600;text-decoration:none;cursor:pointer}
.findings .fbtn.main{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
</style>
<div class="pagehead"><h1>Findings</h1></div>
<section class="card pend-card">
<p class="dim">Entries our servers cannot use as written. Only the named entry is affected, never its whole scope. Nothing is changed or removed until you choose.</p>
{{if .Rows}}<div class="table-wrap"><table class="list-table findings" border="1" cellpadding="4" cellspacing="0">
<colgroup><col style="width:9%"><col style="width:9%"><col style="width:19%"><col style="width:20%"><col style="width:19%"><col></colgroup>
<thead><tr><th>State</th><th>Where</th><th>Entry</th><th>Reason</th><th>Effect now</th><th>Your choice</th></tr></thead><tbody>
{{range .Rows}}<tr><td class="{{.Class}}">{{.State}}</td><td title="{{.Where}}">{{.Where}}</td><td title="{{.Entry}}">{{.Entry}}</td><td title="{{.Reason}}">{{.Reason}}</td><td>{{.Effect}}</td>
<td>{{if .Staged}}<a href="/pending">in Pending changes</a>{{else}}<a class="fbtn main" href="{{.Correct}}">Correct</a>
<form method="post" action="/findings/action" style="display:inline" data-confirm="{{.Confirm}}" onsubmit="return confirm(this.dataset.confirm)"><input type="hidden" name="id" value="{{.ID}}"><button class="fbtn" type="submit" name="action" value="leave">Leave out</button></form>{{if .CanKeep}}
<form method="post" action="/findings/action" style="display:inline"><input type="hidden" name="id" value="{{.ID}}"><button class="fbtn" type="submit" name="action" value="keep">Keep for later</button></form>{{end}}{{end}}</td></tr>
{{end}}</tbody></table></div>
<p class="dim">Leave out removes the entry through Pending changes and keeps a copy. Keep for later moves a reservation to the shelf.</p>
{{else}}<p class="ok">No findings.</p>{{end}}
</section>
`))

func findingRows(live, editable config.Cluster) []findingRow {
	// What live has and the staged configuration no longer does is waiting on Pending changes.
	staged := map[string]int{}
	for _, f := range relayrender.NewFindings(editable, live) {
		staged[f.ID()]++
	}
	var out []findingRow
	for _, f := range relayrender.Findings(live) {
		row := findingRow{ID: f.ID(), State: "used with default", Class: "warn", Where: f.Scope, Entry: f.Entry(),
			Reason: f.Reason, Effect: f.Effect, Correct: findingCorrectURL(f),
			CanKeep: f.Kind == relayrender.FindingReservation && f.Reservation.MAC != "",
			Confirm: "Remove " + f.Entry() + "? The removal waits on Pending changes."}
		if f.NotServed() {
			row.State, row.Class = "not served", "crit"
		}
		if f.Scope == "" {
			row.Where = "cluster"
		}
		if f.Kind == relayrender.FindingOption && len(editable.Scopes[f.Scope].DHCPOptions) == 1 {
			row.Confirm += " It is the scope's only option line, so the default options apply afterwards."
		}
		if staged[row.ID] > 0 {
			staged[row.ID]--
			row.Staged = true
		}
		out = append(out, row)
	}
	return out
}

func findingCorrectURL(f relayrender.Finding) string {
	switch {
	case f.Scope != "":
		return "/scopes/" + url.PathEscape(f.Scope)
	case f.Kind == relayrender.FindingOption:
		return "/config/dhcp"
	default:
		return "/config"
	}
}

func handleFindingsPage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes := nodesIncludingSelf(ref.Load())
		live, _, err := firstReachableConfig(nodes)
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		editable, _, _, err := currentEditableConfig(nodes)
		if err != nil {
			http.Error(w, "fetch pending config: "+err.Error(), http.StatusBadGateway)
			return
		}
		renderTemplate(w, findingsTmpl, findingsPageData{Rows: findingRows(live, editable)}, "findings")
	}
}

var errFindingGone = errors.New("that entry has changed or is gone; reload the findings")

// withoutFinding returns c without the entry f names. Nothing c shares with the result is changed.
func withoutFinding(c config.Cluster, f relayrender.Finding) (config.Cluster, error) {
	c.Scopes = maps.Clone(c.Scopes)
	sc := c.Scopes[f.Scope]
	dropLine := func(list []string, line string) ([]string, error) {
		i := slices.Index(list, line)
		if i < 0 {
			return nil, errFindingGone
		}
		return slices.Delete(slices.Clone(list), i, i+1), nil
	}
	var err error
	switch f.Kind {
	case relayrender.FindingReservation:
		if f.Index >= len(sc.Reservations) {
			return c, errFindingGone
		}
		sc.Reservations = slices.Delete(slices.Clone(sc.Reservations), f.Index, f.Index+1)
	case relayrender.FindingLeaseTime:
		sc.DHCPLeaseTime = ""
	case relayrender.FindingClientDNS:
		var keep []string
		for _, s := range strings.Split(sc.ClientDNSServer, ",") {
			if s = strings.TrimSpace(s); s != "" && s != f.Value {
				keep = append(keep, s)
			}
		}
		sc.ClientDNSServer = strings.Join(keep, ",")
	case relayrender.FindingOption:
		if f.Scope == "" {
			c.DefaultDHCPOptions, err = dropLine(c.DefaultDHCPOptions, f.Value)
			return c, err
		}
		sc.DHCPOptions, err = dropLine(sc.DHCPOptions, f.Value)
	case relayrender.FindingUpstream:
		if c.ScopeDefaults == nil {
			return c, errFindingGone
		}
		d := *c.ScopeDefaults
		d.Upstream, err = dropLine(d.Upstream, f.Value)
		c.ScopeDefaults = &d
		return c, err
	default:
		return c, errFindingGone
	}
	c.Scopes[f.Scope] = sc
	return c, err
}

// handleFindingsAction (POST /findings/action) stages the removal of one entry, after keeping a copy of a reservation.
func handleFindingsAction(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		action := r.PostForm.Get("action")
		if action != "leave" && action != "keep" {
			http.Error(w, "unknown action", http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		nodes := nodesIncludingSelf(cfg)
		c, _, _, err := currentEditableConfig(nodes)
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		found := relayrender.Findings(c)
		// The last of two identical entries is the one left out.
		at := -1
		for i, f := range found {
			if f.ID() == r.PostForm.Get("id") {
				at = i
			}
		}
		if at < 0 {
			http.Error(w, errFindingGone.Error(), http.StatusConflict)
			return
		}
		f := found[at]
		user, _ := userFromContext(r)
		if f.Kind == relayrender.FindingUpstream && !user.HasPermission(webauth.PermEditConfig) {
			http.Error(w, "forbidden: the cluster's DNS servers are an admin's to change", http.StatusForbidden)
			return
		}
		base := replicatedBase(c)
		next, err := withoutFinding(c, f)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if f.Kind == relayrender.FindingReservation {
			view, moved, err := shelfView(nodes, c)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			if next, err = keepReservation(nodes, user.Name, next, view, moved, f, action); err != nil {
				http.Error(w, "nothing was staged: "+err.Error(), http.StatusConflict)
				return
			}
		} else if action == "keep" {
			http.Error(w, "only a reservation can be kept for later", http.StatusBadRequest)
			return
		}
		pushCandidateAndRenderResult(w, cfg, clusterPushPayloadOn(base, next), user, "/findings", "back to the findings")
	}
}

// keepReservation makes sure a copy of the reservation exists before its removal is staged: on the shelf for "keep",
// among the kept entries for "leave".
func keepReservation(nodes []NodeConfig, author string, next, view config.Cluster, moved bool, f relayrender.Finding, action string) (config.Cluster, error) {
	res := f.Reservation
	if action == "leave" {
		if !moved {
			return next, errors.New("a copy can only be kept once the shelf is in the database; use Keep for later")
		}
		n, _, node, err := postShelfChange(nodes, map[string]any{"author": author, "items": []shelfImportItem{},
			"discard": []config.Reservation{res}, "scopes": []string{f.Scope}})
		if err != nil || n != 1 {
			return next, fmt.Errorf("the copy was not saved: %w", cmpErr(err))
		}
		pushAudit(node, author, "shelf.discard", fmt.Sprintf("kept a copy of the reservation %s of scope %s", res.IP, f.Scope))
		return next, nil
	}
	if res.MAC == "" {
		return next, errors.New("the shelf needs a MAC address")
	}
	for _, have := range view.Shelf() {
		if strings.EqualFold(have.MAC, res.MAC) && !devices.Same(have, res) {
			return next, errors.New("the shelf already holds another entry for " + res.MAC)
		}
	}
	if !moved {
		return shelfWrite(next, upsertReservation(shelfAll(next), res)), nil
	}
	_, left, node, err := postShelfImport(nodes, author, []shelfImportItem{{Res: res}})
	if err != nil {
		return next, err
	}
	if len(left) > 0 {
		return next, errors.New(strings.Join(left, "; "))
	}
	pushAudit(node, author, "shelf.shelve", fmt.Sprintf("put the reservation %s of scope %s on the shelf", res.IP, f.Scope))
	return next, nil
}

func cmpErr(err error) error {
	if err == nil {
		return errors.New("the core did not take it")
	}
	return err
}

const maxPendingFindings = 50

func pendingFindings(live, candidate config.Cluster) []string {
	found := relayrender.NewFindings(live, candidate)
	var out []string
	for _, f := range found[:min(len(found), maxPendingFindings)] {
		where := f.Scope
		if where == "" {
			where = "cluster"
		}
		out = append(out, fmt.Sprintf("%s: %s. %s %s", where, f.Entry(), f.Reason, f.Effect))
	}
	if n := len(found) - maxPendingFindings; n > 0 {
		out = append(out, fmt.Sprintf("and %d more", n))
	}
	return out
}
