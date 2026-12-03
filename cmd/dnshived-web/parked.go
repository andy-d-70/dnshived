// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"dnshived/internal/config"
)

type parkedRow struct {
	Name         string
	VLAN         int
	VIP          string
	Reservations int
	Records      int
	At           int64
	Added        string
	// New marks the scopes of the latest import; Staged a scope that is not committed yet.
	New, Staged bool
}

// buildParkedRows lists the parked scopes, newest first. live are the committed ones: a scope that is only
// staged is marked.
func buildParkedRows(parked, live map[string]config.ScopeConfig) []parkedRow {
	var latest int64
	for _, sc := range parked {
		if sc.ParkedNote != nil {
			latest = max(latest, sc.ParkedNote.At)
		}
	}
	rows := make([]parkedRow, 0, len(parked))
	for name, sc := range parked {
		row := parkedRow{Name: name, VLAN: sc.VLANID, VIP: sc.VIP, Reservations: len(sc.Reservations), Records: len(sc.DNSRecords)}
		if n := sc.ParkedNote; n != nil {
			row.At, row.New = n.At, n.At == latest
			row.Added = time.Unix(n.At, 0).Format("2006-01-02 15:04")
			for _, part := range []string{n.By, n.From} {
				if part != "" {
					row.Added += " · " + part
				}
			}
		}
		_, committed := live[name]
		row.Staged = !committed
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b parkedRow) int { return cmp.Or(cmp.Compare(b.At, a.At), cmp.Compare(a.Name, b.Name)) })
	return rows
}

func countNew(rows []parkedRow) int {
	n := 0
	for _, r := range rows {
		if r.New {
			n++
		}
	}
	return n
}

// noteParked records on the named parked scopes where they came from.
func noteParked(parked map[string]config.ScopeConfig, names []string, note config.ParkedNote) map[string]config.ScopeConfig {
	out := maps.Clone(parked)
	for _, name := range names {
		if sc, ok := out[name]; ok {
			n := note
			sc.ParkedNote = &n
			out[name] = sc
		}
	}
	return out
}

// moveParkedScopes returns the live and parked maps after enabling the named scopes
// (all of them when names is empty and all is set). A scope that is also live is refused.
func moveParkedScopes(live, parked map[string]config.ScopeConfig, names []string, all bool) (newLive, newParked map[string]config.ScopeConfig, moved []string, err error) {
	if all {
		names = names[:0]
		for name := range parked {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	newLive = make(map[string]config.ScopeConfig, len(live)+len(names))
	for k, v := range live {
		newLive[k] = v
	}
	newParked = make(map[string]config.ScopeConfig, len(parked))
	for k, v := range parked {
		newParked[k] = v
	}
	for _, name := range names {
		sc, ok := newParked[name]
		if !ok {
			return nil, nil, nil, fmt.Errorf("scope %q is not parked", name)
		}
		if _, dup := newLive[name]; dup {
			return nil, nil, nil, fmt.Errorf("a live scope named %q exists already", name)
		}
		sc.NodeIP, sc.ParkedNote = "", nil
		newLive[name] = sc
		delete(newParked, name)
		moved = append(moved, name)
	}
	return newLive, newParked, moved, nil
}

func handleParkedEnable(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		current, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		all := r.PostForm.Get("all") != ""
		var names []string
		for _, n := range r.PostForm["name"] {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
		if !all && len(names) == 0 {
			http.Error(w, "no parked scope chosen", http.StatusBadRequest)
			return
		}
		live, parked, moved, err := moveParkedScopes(current.Scopes, current.ParkedScopes, names, all)
		if err != nil {
			http.Error(w, "not staged: "+err.Error(), http.StatusBadRequest)
			return
		}
		if len(moved) == 0 {
			http.Redirect(w, r, "/scopes", http.StatusSeeOther)
			return
		}
		payload := clusterPushPayloadFrom(current)
		payload.Scopes = live
		payload.ParkedScopes = &parked
		user, _ := userFromContext(r)
		pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes", "back to scopes")
	}
}

func handleParkedRemove(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		current, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		names := r.PostForm["name"]
		if len(names) == 0 {
			http.Error(w, "no parked scope chosen", http.StatusBadRequest)
			return
		}
		parked := maps.Clone(current.ParkedScopes)
		for _, name := range names {
			if _, ok := parked[name]; !ok {
				http.Error(w, fmt.Sprintf("scope %q is not parked", name), http.StatusNotFound)
				return
			}
			delete(parked, name)
		}
		payload := clusterPushPayloadFrom(current)
		payload.Scopes = current.Scopes
		payload.ParkedScopes = &parked
		user, _ := userFromContext(r)
		pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes", "back to scopes")
	}
}

const parkedSectionHTML = `{{if .Parked}}
<style>.chip.new{background:var(--accent);color:var(--on-accent)}tr.fresh td{background:color-mix(in srgb,var(--accent) 7%,transparent)}</style>
<h2 id="parked" style="margin-top:1.4rem">Parked scopes <span class="count-badge">{{len .Parked}}</span></h2>
<p class="dim">Kept in the configuration, but nothing is built or served for them: no VLAN interface, no VRRP, no DHCP or DNS. Enabling stages them as pending changes; nothing changes until you commit.</p>
<div class="listbar">
<input type="search" data-list-q="parked" placeholder="Filter: name, VLAN, subnet, file…" aria-label="Filter parked scopes">
<button type="button" class="lchip sel" data-list="parked" data-show="all">All {{len .Parked}}</button>
{{if .ParkedNew}}<button type="button" class="lchip" data-list="parked" data-show="new">Last import {{.ParkedNew}}</button>{{end}}
<span class="grow"></span>
<form class="selform" data-sel="parked" method="post" action="/scopes/parked/enable" hidden>
<span class="sel-count"></span>
<button class="lbtn" type="submit" data-confirm="Stage enabling %d parked scope(s)? VLAN interfaces, VRRP and DHCP/DNS serving start after the commit.">Enable</button>
<button class="lbtn caution" type="submit" formaction="/scopes/parked/remove" data-confirm="Stage removing %d parked scope(s) from the configuration?">Remove&hellip;</button>
<button class="lbtn sel-clear" type="button">Clear</button>
</form>
<a href="#" class="allsel" data-sel="parked">select all shown</a>
</div>
<div class="table-wrap"><table class="list-table client-list" border="1" cellpadding="4" cellspacing="0">
<colgroup><col class="sel-col"><col style="width:18%"><col style="width:7%"><col style="width:16%"><col style="width:10%"><col style="width:10%"><col><col style="width:3.5rem"></colgroup>
<thead><tr><th class="sel-cell"><input type="checkbox" class="pagesel" data-sel="parked" aria-label="Select the shown parked scopes"></th><th data-col="name">Scope</th><th data-col="vlan">VLAN</th><th data-col="vip">VIP</th><th data-col="res">Reservations</th><th data-col="rec">DNS records</th><th data-col="at">Added</th><th></th></tr></thead>
<tbody id="parked-rows" data-list="parked" data-sort="at" data-desc="1" data-show-param="parked=new" data-pager="10,25,50,100,all" data-pager-key="parked">
{{range .Parked}}<tr{{if .New}} class="fresh"{{end}} data-name="{{.Name}}" data-vlan="{{.VLAN}}" data-vip="{{.VIP}}" data-res="{{.Reservations}}" data-rec="{{.Records}}" data-at="{{.At}}"{{if .New}} data-flag-new{{end}}>
<td class="sel-cell"><input type="checkbox" class="rowsel" data-sel="parked" value="{{.Name}}" aria-label="Select {{.Name}}"></td>
<td>{{.Name}}{{if .New}} <span class="chip new">new</span>{{end}}{{if .Staged}} <span class="chip warn" title="staged, not committed yet">pending</span>{{end}}</td><td>{{.VLAN}}</td><td>{{.VIP}}</td><td>{{.Reservations}}</td><td>{{.Records}}</td><td title="{{.Added}}">{{if .Added}}{{.Added}}{{else}}<span class="dim">—</span>{{end}}</td>
<td style="text-align:center"><details class="row-menu"><summary aria-haspopup="menu" title="actions for {{.Name}}">&#9776;</summary><div class="row-menu-list" role="menu">
<form method="post" action="/scopes/parked/enable"><input type="hidden" name="name" value="{{.Name}}"><button type="submit" role="menuitem">Enable</button></form>
<form method="post" action="/scopes/parked/remove" onsubmit="return confirm('Remove the parked scope {{.Name}} from the configuration?')"><input type="hidden" name="name" value="{{.Name}}"><button type="submit" role="menuitem" class="danger">Remove&hellip;</button></form>
</div></details></td></tr>
{{end}}</tbody></table></div>
<script type="application/json" id="all-parked">[]</script>
` + clientListHTML + `
{{end}}`
