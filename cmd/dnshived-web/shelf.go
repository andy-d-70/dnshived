package main

import (
	"fmt"
	"html/template"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"dnshived/internal/config"
)

const shelfMaxOptions = 1024

// shelfEntry is one shelved reservation. The shelf belongs to the cluster, not to a scope.
type shelfEntry struct {
	Res config.Reservation
}

func (e shelfEntry) Key() string { return strings.ToLower(e.Res.MAC) }

func (e shelfEntry) Names() string { return strings.Join(e.Res.Names, ", ") }

// shelfAll is the whole shelf: the cluster's list, then the entries older versions kept with a scope (read, never
// written back there), one per MAC address.
func shelfAll(c config.Cluster) []config.Reservation {
	out := slices.Clone(c.ReservationShelf)
	seen := map[string]bool{}
	for _, r := range out {
		seen[strings.ToLower(r.MAC)] = true
	}
	for _, name := range slices.Sorted(maps.Keys(c.Scopes)) {
		for _, r := range c.Scopes[name].Shelved {
			if !seen[strings.ToLower(r.MAC)] {
				seen[strings.ToLower(r.MAC)] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// shelfWrite makes list the shelf and takes the entries kept with scopes off them: they are in the list.
func shelfWrite(c config.Cluster, list []config.Reservation) config.Cluster {
	c.ReservationShelf = list
	scopes := maps.Clone(c.Scopes)
	for name, sc := range scopes {
		if len(sc.Shelved) > 0 {
			sc.Shelved = nil
			scopes[name] = sc
		}
	}
	c.Scopes = scopes
	return c
}

func shelfEntries(c config.Cluster) []shelfEntry {
	var out []shelfEntry
	for _, r := range shelfAll(c) {
		out = append(out, shelfEntry{Res: r})
	}
	return out
}

// shelve moves the reservations with the given addresses out of the scope onto the shelf. A shelved entry with the
// same MAC address is replaced by the one that was in use.
func shelve(c config.Cluster, scope string, ips []string) (config.Cluster, int) {
	sc := c.Scopes[scope]
	kept, picked := withoutReservations(sc.Reservations, ips)
	sc.Reservations = kept
	shelf := shelfAll(c)
	for _, r := range picked {
		shelf = upsertReservation(shelf, r)
	}
	c = shelfWrite(c, shelf)
	c.Scopes[scope] = sc
	return c, len(picked)
}

// shelfUsable reports whether a may get a reservation in a scope with network pfx: inside it, not the network,
// broadcast, the scope's own or the gateway address, and not in taken.
func shelfUsable(a netip.Addr, pfx netip.Prefix, sc config.ScopeConfig, taken map[netip.Addr]bool) bool {
	if !a.Is4() || !pfx.Contains(a) || taken[a] {
		return false
	}
	if pfx.Bits() < 31 && (a == pfx.Addr() || a == lastAddr4(pfx)) {
		return false
	}
	if vip, err := netip.ParsePrefix(sc.VIP); err == nil && vip.Addr() == a {
		return false
	}
	if gw, err := netip.ParseAddr(sc.Gateway); err == nil && gw == a {
		return false
	}
	return true
}

// shelfFree lists up to limit usable addresses of the scope's network, lowest first.
func shelfFree(sc config.ScopeConfig, pfx netip.Prefix, taken map[netip.Addr]bool, limit int) []netip.Addr {
	var out []netip.Addr
	for a := pfx.Addr(); pfx.Contains(a) && len(out) < limit; a = a.Next() {
		if shelfUsable(a, pfx, sc, taken) {
			out = append(out, a)
		}
	}
	return out
}

// shelfPropose gives old an address in the scope's network: the same one when it fits and is free, else the same
// host part in the new network, else the lowest free address. ok is false when the network has none left.
func shelfPropose(old netip.Addr, pfx netip.Prefix, sc config.ScopeConfig, taken map[netip.Addr]bool) (netip.Addr, bool) {
	if shelfUsable(old, pfx, sc, taken) {
		return old, true
	}
	if old.Is4() {
		o, n := old.As4(), pfx.Addr().As4()
		host := ^uint32(0) >> pfx.Bits()
		if pfx.Bits() == 0 {
			host = ^uint32(0)
		}
		ov := uint32(o[0])<<24 | uint32(o[1])<<16 | uint32(o[2])<<8 | uint32(o[3])
		nv := uint32(n[0])<<24 | uint32(n[1])<<16 | uint32(n[2])<<8 | uint32(n[3])
		v := nv&^host | ov&host
		cand := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if shelfUsable(cand, pfx, sc, taken) {
			return cand, true
		}
	}
	if free := shelfFree(sc, pfx, taken, 1); len(free) > 0 {
		return free[0], true
	}
	return netip.Addr{}, false
}

func inDynamicRange(sc config.ScopeConfig, a netip.Addr) bool {
	lo, e1 := netip.ParseAddr(sc.DHCPRange[0])
	hi, e2 := netip.ParseAddr(sc.DHCPRange[1])
	return e1 == nil && e2 == nil && a.Compare(lo) >= 0 && a.Compare(hi) <= 0
}

type shelfChoice struct {
	Value, Label string
	Selected     bool
}

type shelfCopyRow struct {
	Index        int
	Key          string
	MAC, Host    string
	Descr, Old   string
	Changed      bool
	Choices      []shelfChoice
	Unavailable  bool
	NoteChanged  string
	ProposedText string
}

type shelfCopyData struct {
	Dest, Net string
	Rows      []shelfCopyRow
	Moved     int
}

// shelfCopyRows proposes an address of the destination scope for every entry and lists the free ones to choose from.
func shelfCopyRows(c config.Cluster, dest string, entries []shelfEntry) (shelfCopyData, error) {
	sc, ok := c.Scopes[dest]
	if !ok {
		return shelfCopyData{}, fmt.Errorf("unknown scope %q", dest)
	}
	vip, err := netip.ParsePrefix(sc.VIP)
	if err != nil {
		return shelfCopyData{}, fmt.Errorf("scope %q has no usable network", dest)
	}
	pfx := vip.Masked()
	taken := map[netip.Addr]bool{}
	for _, r := range sc.Reservations {
		if a, err := netip.ParseAddr(r.IP); err == nil {
			taken[a] = true
		}
	}
	data := shelfCopyData{Dest: dest, Net: pfx.String()}
	free := shelfFree(sc, pfx, taken, shelfMaxOptions)
	for i, e := range entries {
		row := shelfCopyRow{Index: i, Key: e.Key(), MAC: e.Res.MAC, Host: e.Res.Hostname, Descr: e.Res.Description, Old: e.Res.IP}
		old, _ := netip.ParseAddr(e.Res.IP)
		prop, ok := shelfPropose(old, pfx, sc, taken)
		if !ok {
			row.Unavailable = true
			data.Rows = append(data.Rows, row)
			continue
		}
		taken[prop] = true
		row.Changed = prop != old
		opts := []netip.Addr{prop}
		for _, a := range free {
			if a != prop && !taken[a] {
				opts = append(opts, a)
			}
		}
		slices.SortFunc(opts, netip.Addr.Compare)
		for _, a := range opts {
			label := a.String()
			if inDynamicRange(sc, a) {
				label += " (dynamic range)"
			}
			row.Choices = append(row.Choices, shelfChoice{Value: a.String(), Label: label, Selected: a == prop})
		}
		data.Rows = append(data.Rows, row)
	}
	return data, nil
}

// shelfApplied is the set of row indexes a copy added to the scope (or found there already).
func shelfApplied(checked []checkedRow, take map[int]bool) map[int]bool {
	done := map[int]bool{}
	for _, cr := range checked {
		if cr.Status == resSame || ((cr.Status == resOK || cr.Status == resWarn) && take[cr.Index]) {
			done[cr.Index] = true
		}
	}
	return done
}

// shelfRemove returns the configuration with the given entries taken off the shelf.
func shelfRemove(c config.Cluster, entries []shelfEntry) config.Cluster {
	gone := map[string]bool{}
	for _, e := range entries {
		gone[e.Key()] = true
	}
	return shelfWrite(c, slices.DeleteFunc(shelfAll(c), func(r config.Reservation) bool { return gone[strings.ToLower(r.MAC)] }))
}

type shelfPageData struct {
	Entries []shelfEntry
	Scopes  []string
}

var shelfTabs = `<div class="tabs" role="tablist"><a class="tab-link" href="/scopes" aria-selected="false">Scopes</a><a class="tab-link" href="/scopes/options" aria-selected="false">Defaults for new scopes</a><a class="tab-link" href="/shelf" aria-selected="true">Reservation shelf</a></div>`

var shelfPageTmpl = template.Must(newTemplate("shelf").Parse(`<!doctype html>
<title>dnshived-web — reservation shelf</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>Reservation shelf</h1></div>
` + shelfTabs + `
<section class="card pend-card">
<p class="dim">Reservations kept for later. Nothing serves them. The shelf belongs to the whole cluster, not to a scope. Shelve reservations from a scope's list or import them straight onto it; copy them to any scope: when the address does not fit the network of that scope, the same host part is offered, or you pick a free address.</p>
{{if .Entries}}
<div class="listbar">
<input type="search" data-list-q="shelf" placeholder="Filter: name, IP, MAC…" aria-label="Filter the shelf">
<span class="grow"></span>
<form class="selform" data-sel="shelf" method="post" action="/shelf/action" hidden>
<span class="sel-count"></span>
<select name="dest" class="js-combo" aria-label="Copy to scope" required><option value="" selected disabled>copy to scope…</option>{{range .Scopes}}<option value="{{.}}">{{.}}</option>{{end}}</select>
<button class="lbtn primary" type="submit" name="action" value="copy" data-keep>Copy to scope…</button>
<button class="lbtn caution" type="submit" name="action" value="delete" data-confirm="Delete %d shelved reservation(s) for good? A backup is taken first.">Delete&hellip;</button>
<button class="lbtn sel-clear" type="button">Clear</button>
</form>
<a href="#" class="allsel" data-sel="shelf">select all shown</a>
</div>
<div class="table-wrap"><table class="list-table client-list" border="1" cellpadding="4" cellspacing="0">
<colgroup><col class="sel-col"><col style="width:16%"><col style="width:18%"><col style="width:20%"><col style="width:22%"><col></colgroup>
<thead><tr><th class="sel-cell"><input type="checkbox" class="pagesel" data-sel="shelf" aria-label="Select the shown entries"></th><th data-col="ip">IP</th><th data-col="mac">MAC</th><th data-col="name">Hostname</th><th data-col="names">Extra names</th><th data-col="descr">Description</th></tr></thead>
<tbody data-list="shelf" data-sort="ip" data-pager="10,25,50,100,all" data-pager-key="shelf">
{{range .Entries}}<tr data-ip="{{.Res.IP}}" data-mac="{{.Res.MAC}}" data-name="{{.Res.Hostname}}" data-names="{{.Names}}" data-descr="{{.Res.Description}}">
<td class="sel-cell"><input type="checkbox" class="rowsel" data-sel="shelf" value="{{.Key}}" aria-label="Select {{.Res.MAC}}"></td>
<td class="mono">{{.Res.IP}}</td><td class="mono">{{.Res.MAC}}</td><td title="{{.Res.Hostname}}">{{or .Res.Hostname "—"}}</td><td title="{{.Names}}">{{or .Names "—"}}</td><td title="{{.Res.Description}}" style="max-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{or .Res.Description "—"}}</td></tr>
{{end}}</tbody></table></div>
{{else}}<p class="dim">The shelf is empty. Select reservations in a scope and choose Shelve.</p>{{end}}
</section>
`))

var shelfCopyTmpl = template.Must(newTemplate("shelf-copy").Parse(`<!doctype html>
<title>dnshived-web — copy from the shelf</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>Copy to {{.Dest}}</h1><span class="dim">network {{.Net}}</span></div>
<section class="card pend-card">
<form method="post" action="/shelf/stage">
<input type="hidden" name="dest" value="{{.Dest}}">
<div class="table-wrap"><table class="list-table" border="1" cellpadding="4" cellspacing="0">
<colgroup><col style="width:3rem"><col style="width:15%"><col style="width:16%"><col style="width:14%"><col style="width:20%"><col></colgroup>
<thead><tr><th>Take</th><th>MAC</th><th>Hostname</th><th>Was</th><th>Address in {{.Dest}}</th><th>Note</th></tr></thead><tbody>
{{range .Rows}}<tr><td style="text-align:center"><input type="hidden" name="key" value="{{.Key}}">{{if .Unavailable}}—{{else}}<input type="checkbox" name="take" value="{{.Index}}" checked aria-label="Take {{.MAC}}">{{end}}</td>
<td class="mono">{{.MAC}}</td><td title="{{.Descr}}">{{or .Host "—"}}</td><td class="mono">{{.Old}}</td>
<td>{{if .Unavailable}}<span class="crit">no free address</span>{{else}}<select name="ip_{{.Index}}" class="js-combo" aria-label="Address for {{.MAC}}">{{range .Choices}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Label}}</option>{{end}}</select>{{end}}</td>
<td class="dim">{{if .Unavailable}}the network has no free address left{{else if .Changed}}the old address does not fit here; the same host part or the lowest free one is offered{{else}}keeps its address{{end}}</td></tr>
{{end}}</tbody></table></div>
<p><label><input type="checkbox" name="remove" value="1"> take the copied entries off the shelf (a move)</label></p>
<p class="dim">Nothing is overwritten: an entry whose MAC address is reserved in {{.Dest}} already is left out and reported. The copies wait on Pending changes.</p>
<p class="form-actions"><a href="/shelf" class="btn-cancel">Cancel</a><button type="submit" class="btn-primary">Stage the copy</button></p>
</form>
</section>
`))

func shelfSelected(c config.Cluster, keys []string) []shelfEntry {
	var out []shelfEntry
	seen := map[string]bool{}
	all := shelfAll(c)
	for _, k := range keys {
		k = strings.ToLower(k)
		if seen[k] {
			continue
		}
		seen[k] = true
		for _, r := range all {
			if strings.ToLower(r.MAC) == k {
				out = append(out, shelfEntry{Res: r})
			}
		}
	}
	return out
}

func handleShelfPage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(ref.Load()))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		renderTemplate(w, shelfPageTmpl, shelfPageData{Entries: shelfEntries(c), Scopes: resImportScopeNames(c)}, "shelf")
	}
}

// handleShelfAction (POST /shelf/action) shows the copy preview for the selected entries or deletes them.
func handleShelfAction(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		nodes := nodesIncludingSelf(cfg)
		c, _, _, err := currentEditableConfig(nodes)
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		entries := shelfSelected(c, r.PostForm["name"])
		if len(entries) == 0 {
			http.Error(w, "none of the selected entries is on the shelf any more", http.StatusConflict)
			return
		}
		switch r.PostForm.Get("action") {
		case "copy":
			data, err := shelfCopyRows(c, r.PostForm.Get("dest"), entries)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			renderTemplate(w, shelfCopyTmpl, data, "shelf")
		case "delete":
			if c.BackupPassword == "" {
				http.Error(w, "no backup password is set: set one on the Backup page first, a delete from the shelf always takes a backup", http.StatusConflict)
				return
			}
			made, failed := createBackups(nodes, c.BackupReplicateToPeers, func(n NodeConfig) error {
				return createBackupOnNode(n, c.BackupPassword, fmt.Sprintf("before deleting %d shelved reservations", len(entries)))
			})
			if made == 0 {
				http.Error(w, "no backup could be made, nothing was deleted: "+strings.Join(failed, "; "), http.StatusBadGateway)
				return
			}
			payload := clusterPushPayloadFrom(shelfRemove(c, entries))
			user, _ := userFromContext(r)
			pushCandidateAndRenderResult(w, cfg, payload, user, "/shelf", "back to the shelf")
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}
}

// handleShelfStage (POST /shelf/stage) copies the ticked entries into the destination scope as one pending change.
func handleShelfStage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		dest, keys := r.PostForm.Get("dest"), r.PostForm["key"]
		cfg := ref.Load()
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		sc, ok := c.Scopes[dest]
		if !ok {
			http.Error(w, "scope not present in cluster config: "+dest, http.StatusNotFound)
			return
		}
		take := map[int]bool{}
		for _, v := range r.PostForm["take"] {
			if i, err := strconv.Atoi(v); err == nil && i >= 0 && i < len(keys) {
				take[i] = true
			}
		}
		entries := shelfSelected(c, keys)
		byKey := map[string]shelfEntry{}
		for _, e := range entries {
			byKey[e.Key()] = e
		}
		var rows []resImportRow
		var rowEntries []shelfEntry
		for i, k := range keys {
			e, ok := byKey[k]
			ip := r.PostForm.Get("ip_" + strconv.Itoa(i))
			if !ok || !take[i] || ip == "" {
				continue
			}
			rows = append(rows, resImportRow{Line: len(rows) + 1, IP: ip, MAC: e.Res.MAC, Host: e.Res.Hostname,
				Descr: e.Res.Description, CID: e.Res.ClientID, Names: strings.Join(e.Res.Names, ","), Lease: e.Res.LeaseTime})
			rowEntries = append(rowEntries, e)
		}
		if len(rows) == 0 {
			renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: dest, Title: "Nothing staged", Note: "No entry was ticked."}, "shelf")
			return
		}
		checked := resCheckImport(c, dest, rows)
		takeAll := map[int]bool{}
		for i := range rows {
			takeAll[i] = true
		}
		next, added, left := resApplyImport(sc, checked, takeAll, config.NewReservationID)
		if added == 0 {
			renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: dest, Title: "Nothing staged", Note: "Nothing could be copied. " + strings.Join(left, "; ")}, "shelf")
			return
		}
		base := c
		if r.PostForm.Get("remove") == "1" {
			var done []shelfEntry
			for i := range shelfApplied(checked, takeAll) {
				done = append(done, rowEntries[i])
			}
			base = shelfRemove(c, done)
		}
		payload := clusterPushPayloadFrom(base)
		payload.Scopes = maps.Clone(base.Scopes)
		payload.Scopes[dest] = next
		user, _ := userFromContext(r)
		id, err := bulkResults.put(bulkResult{user: user.Name, Done: fmt.Sprintf("%d reservation(s) copied from the shelf", added), Skipped: left})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/"+url.PathEscape(dest)+"?bulk="+id, "back to the scope")
	}
}
