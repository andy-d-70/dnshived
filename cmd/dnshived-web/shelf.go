package main

import (
	"fmt"
	"html/template"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"dnshived/internal/config"
)

const shelfMaxOptions = 1024

// shelfMaxDests bounds how many scopes one copy goes to.
const shelfMaxDests = 200

// shelfEntry is one shelved reservation. The shelf belongs to the cluster, not to a scope.
type shelfEntry struct {
	Res config.Reservation
}

func (e shelfEntry) Key() string { return strings.ToLower(e.Res.MAC) }

func (e shelfEntry) Names() string { return strings.Join(e.Res.Names, ", ") }

// Vendor is the registered owner of the entry's MAC address.
func (e shelfEntry) Vendor() string {
	name, _ := vendorOf(e.Res.MAC)
	return name
}

func (e shelfEntry) Symbol() template.HTML { return deviceSymbol(e.Vendor()) }

func shelfAll(c config.Cluster) []config.Reservation { return c.Shelf() }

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
	Bulk    *bulkResult
	Entries []shelfEntry
	Scopes  []string
	Dest    string
}

var shelfPageTmpl = template.Must(newTemplate("shelf").Parse(`<!doctype html>
<title>dnshived-web — reservation shelf</title>
` + styleHTML + navHTML + `
<style>
.listbar details.row-menu>summary.lbtn{width:auto;font-size:inherit;line-height:inherit;padding:0 .8rem}
.listbar details.destpick{background:transparent;border:0;box-shadow:none;padding:0;margin:0}
</style>
<div class="pagehead"><h1>Reservation shelf</h1></div>
{{with .Bulk}}<div class="card" role="status"><b>{{.Done}}</b>{{if .Skipped}}<details open><summary>{{len .Skipped}} noted</summary><ul>{{range .Skipped}}<li>{{.}}</li>{{end}}</ul></details>{{end}}</div>{{end}}
<section class="card pend-card">
<p class="dim">Reservations kept for later. Nothing serves them. The shelf belongs to the whole cluster, not to a scope. Shelve reservations from a scope's list or import them straight onto it; copy them to any scope: when the address does not fit the network of that scope, the same host part is offered, or you pick a free address.</p>
{{if .Entries}}
{{with .Dest}}<p>Tick the reservations to add to <b>{{.}}</b>, then choose <b>Copy to the ticked scopes</b>. {{.}} is ticked already.</p>{{end}}
<div class="listbar">
<input type="search" data-list-q="shelf" placeholder="Filter: name, IP, MAC, vendor…" aria-label="Filter the shelf">
<span class="grow"></span>
<form class="selform" id="shelf-selected" data-sel="shelf" method="post" action="/shelf/action" hidden>
<span class="sel-count"></span>
<details class="destpick"><summary class="lbtn">Scopes…</summary><div class="card" style="position:absolute;z-index:20;max-height:18rem;overflow:auto;padding:.5rem .7rem"><input type="search" placeholder="Filter scopes…" aria-label="Filter the scopes" oninput="var q=this.value.toLowerCase();this.parentNode.querySelectorAll('label').forEach(function(l){l.hidden=l.textContent.toLowerCase().indexOf(q)<0})">{{range .Scopes}}<label style="display:block"><input type="checkbox" name="dest" value="{{.}}"{{if eq . $.Dest}} checked{{end}}> {{.}}</label>{{end}}</div></details>
<button class="lbtn primary" type="submit" name="action" value="copy" data-keep>Copy to the ticked scopes…</button>
</form>
<details class="row-menu"><summary class="lbtn" aria-haspopup="menu">Actions &#9662;</summary><div class="row-menu-list" role="menu">
<button type="submit" form="shelf-selected" name="action" value="delete" class="danger" data-confirm="Delete %d shelved reservation(s) from the shelf? A backup is taken first.">Delete selected&hellip;</button>
<button type="button" form="shelf-selected" class="sel-clear">Clear selection</button>
<a href="#" class="allsel" data-sel="shelf">Select all shown</a>
<a href="/reservations/import?shelf=1">Import…</a>
<a href="/shelf/kept">Removed entries…</a>
</div></details>
</div>
<div class="table-wrap"><table class="list-table client-list" border="1" cellpadding="4" cellspacing="0">
<colgroup><col class="sel-col"><col style="width:13%"><col style="width:15%"><col style="width:18%"><col style="width:17%"><col style="width:18%"><col><col style="width:3.5rem"></colgroup>
<thead><tr><th class="sel-cell"><input type="checkbox" class="pagesel" data-sel="shelf" aria-label="Select the shown entries"></th><th data-col="ip">IP</th><th data-col="mac">MAC</th><th data-col="vendor">Vendor</th><th data-col="name">Hostname</th><th data-col="names">Extra names</th><th data-col="descr">Description</th><th></th></tr></thead>
<tbody data-list="shelf" data-sort="ip" data-pager="10,25,50,100,all" data-pager-key="shelf">
{{range .Entries}}<tr data-ip="{{.Res.IP}}" data-mac="{{.Res.MAC}}" data-vendor="{{.Vendor}}" data-name="{{.Res.Hostname}}" data-names="{{.Names}}" data-descr="{{.Res.Description}}">
<td class="sel-cell"><input type="checkbox" class="rowsel" data-sel="shelf" value="{{.Key}}" aria-label="Select {{.Res.MAC}}"></td>
<td class="mono">{{.Res.IP}}</td><td class="mono">{{.Res.MAC}}</td><td title="{{.Vendor}}" style="max-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{.Symbol}}{{.Vendor}}</td><td title="{{.Res.Hostname}}">{{or .Res.Hostname "—"}}</td><td title="{{.Names}}">{{or .Names "—"}}</td><td title="{{.Res.Description}}" style="max-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{or .Res.Description "—"}}</td>
<td style="text-align:center"><details class="row-menu"><summary aria-haspopup="menu" title="actions for {{.Res.MAC}}">&#9776;</summary><div class="row-menu-list" role="menu"><button type="button" role="menuitem" data-devnames data-mac="{{.Res.MAC}}" data-ip="{{.Res.IP}}" data-names="{{.Names}}" data-back="shelf">DNS names…</button></div></details></td></tr>
{{end}}</tbody></table></div>
<script type="application/json" id="all-shelf">[]</script>
{{else}}<p class="dim">The shelf is empty. Import reservations, or select some in a scope and choose Shelve.</p>
<p><a class="lbtn primary" href="/reservations/import?shelf=1">Import…</a> <a class="lbtn" href="/shelf/kept">Removed entries…</a></p>{{end}}
</section>
` + devNamesDialogHTML + selectionHTML + clientListHTML + rowMenuScriptHTML))

type shelfCopyPage struct {
	Keys  []string
	Dests []shelfCopyData
}

var shelfCopyTmpl = template.Must(newTemplate("shelf-copy").Parse(`<!doctype html>
<title>dnshived-web — copy from the shelf</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>Copy to {{len .Dests}} scope(s)</h1></div>
<form method="post" action="/shelf/stage">
{{range .Keys}}<input type="hidden" name="key" value="{{.}}">{{end}}
{{range $di, $d := .Dests}}<section class="card pend-card">
<h3>{{$d.Dest}} <span class="dim">network {{$d.Net}}</span></h3>
<input type="hidden" name="dest" value="{{$d.Dest}}">
<div class="table-wrap"><table class="list-table" border="1" cellpadding="4" cellspacing="0">
<colgroup><col style="width:3rem"><col style="width:15%"><col style="width:16%"><col style="width:14%"><col style="width:20%"><col></colgroup>
<thead><tr><th>Take</th><th>MAC</th><th>Hostname</th><th>Was</th><th>Address in {{$d.Dest}}</th><th>Note</th></tr></thead><tbody>
{{range $d.Rows}}<tr><td style="text-align:center">{{if .Unavailable}}—{{else}}<input type="checkbox" name="take" value="{{$di}}:{{.Index}}" checked aria-label="Take {{.MAC}} into {{$d.Dest}}">{{end}}</td>
<td class="mono">{{.MAC}}</td><td title="{{.Descr}}">{{or .Host "—"}}</td><td class="mono">{{.Old}}</td>
<td>{{if .Unavailable}}<span class="crit">no free address</span>{{else}}<select name="ip_{{$di}}_{{.Index}}" class="js-combo" aria-label="Address for {{.MAC}}">{{range .Choices}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Label}}</option>{{end}}</select>{{end}}</td>
<td class="dim">{{if .Unavailable}}the network has no free address left{{else if .Changed}}the old address does not fit here; the same host part or the lowest free one is offered{{else}}keeps its address{{end}}</td></tr>
{{end}}</tbody></table></div></section>{{end}}
<section class="card pend-card">
<p><label><input type="checkbox" name="remove" value="1"> take the copied entries off the shelf (a move: only entries that went into every selected scope leave, once the change is committed)</label></p>
<p class="dim">Nothing is overwritten: an entry whose MAC address is reserved in a scope already is left out of that scope and reported. The same MAC address in several scopes is allowed and only noted. The copies wait on Pending changes.</p>
<p class="form-actions"><a href="/shelf" class="btn-cancel">Cancel</a><button type="submit" class="btn-primary">Stage the copy</button></p>
</section>
</form>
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
		if c, _, err = shelfView(nodesIncludingSelf(ref.Load()), c); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		data := shelfPageData{Entries: shelfEntries(c), Scopes: resImportScopeNames(c)}
		if dest := r.URL.Query().Get("dest"); c.Scopes != nil {
			if _, ok := c.Scopes[dest]; ok {
				data.Dest = dest
			}
		}
		if id := r.URL.Query().Get("bulk"); id != "" {
			user, _ := userFromContext(r)
			if res, ok := bulkResults.get(id, user.Name); ok {
				data.Bulk = &res
			}
		}
		renderTemplate(w, shelfPageTmpl, data, "shelf")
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
		c, moved, err := shelfView(nodes, c)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		entries := shelfSelected(c, r.PostForm["name"])
		if len(entries) == 0 {
			http.Error(w, "none of the selected entries is on the shelf any more", http.StatusConflict)
			return
		}
		switch r.PostForm.Get("action") {
		case "copy":
			dests := slices.Compact(slices.Sorted(slices.Values(r.PostForm["dest"])))
			if len(dests) == 0 || len(dests) > shelfMaxDests {
				http.Error(w, fmt.Sprintf("choose between 1 and %d scopes", shelfMaxDests), http.StatusBadRequest)
				return
			}
			page := shelfCopyPage{}
			for _, e := range entries {
				page.Keys = append(page.Keys, e.Key())
			}
			for _, dest := range dests {
				data, err := shelfCopyRows(c, dest, entries)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				page.Dests = append(page.Dests, data)
			}
			renderTemplate(w, shelfCopyTmpl, page, "shelf")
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
			user, _ := userFromContext(r)
			if !moved {
				base := replicatedBase(c)
				payload := clusterPushPayloadOn(base, shelfRemove(c, entries))
				pushCandidateAndRenderResult(w, cfg, payload, user, "/shelf", "back to the shelf")
				return
			}
			gone := make([]config.Reservation, len(entries))
			for i, e := range entries {
				gone[i] = e.Res
			}
			n, left, node, err := postShelfChange(nodes, map[string]any{"author": user.Name, "items": []shelfImportItem{}, "removes": gone})
			if err != nil {
				http.Error(w, "nothing was deleted: "+err.Error(), http.StatusBadGateway)
				return
			}
			pushAudit(node, user.Name, "shelf.delete", fmt.Sprintf("deleted %d shelved reservation(s)", n))
			id, err := bulkResults.put(bulkResult{user: user.Name, Done: fmt.Sprintf("%d shelved reservation(s) deleted", n), Skipped: left})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			http.Redirect(w, r, "/shelf?bulk="+id, http.StatusSeeOther)
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}
}

// handleShelfStage (POST /shelf/stage) copies the ticked entries into the destination scopes as one pending change.
func handleShelfStage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		dests, keys := r.PostForm["dest"], r.PostForm["key"]
		if len(dests) == 0 || len(dests) > shelfMaxDests || len(keys) == 0 || len(keys) > config.MaxShelfEntries {
			http.Error(w, "nothing to copy", http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		view, moved, err := shelfView(nodesIncludingSelf(cfg), c)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		take := map[string]bool{}
		for _, v := range r.PostForm["take"] {
			take[v] = true
		}
		byKey := map[string]shelfEntry{}
		for _, e := range shelfSelected(view, keys) {
			byKey[e.Key()] = e
		}
		base := replicatedBase(c)
		out := shelfStageCopy(view, dests, keys, byKey, func(di, i int) (string, bool) {
			return r.PostForm.Get(fmt.Sprintf("ip_%d_%d", di, i)), take[fmt.Sprintf("%d:%d", di, i)]
		}, r.PostForm.Get("remove") == "1")
		if out.added == 0 {
			renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: strings.Join(dests, ", "), Title: "Nothing staged", Note: "Nothing could be copied. " + strings.Join(out.left, "; ")}, "shelf")
			return
		}
		user, _ := userFromContext(r)
		if moved {
			// The entries leave the shelf only when the copies are committed.
			out.cluster.ReservationShelf = c.ReservationShelf
			if len(out.done) > 0 {
				if _, _, _, err := postShelfChange(nodesIncludingSelf(cfg), map[string]any{"author": user.Name, "items": []shelfImportItem{}, "leaving": out.done, "scopes": dests}); err != nil {
					http.Error(w, "nothing was staged: "+err.Error(), http.StatusBadGateway)
					return
				}
			}
		}
		payload := clusterPushPayloadOn(base, out.cluster)
		id, err := bulkResults.put(bulkResult{user: user.Name, Done: fmt.Sprintf("%d reservation(s) copied from the shelf to %d scope(s)", out.added, len(dests)), Skipped: out.left})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		back, label := "/shelf?bulk="+id, "back to the shelf"
		if len(dests) == 1 {
			back, label = "/scopes/"+url.PathEscape(dests[0])+"?bulk="+id, "back to the scope"
		}
		pushCandidateAndRenderResult(w, cfg, payload, user, back, label)
	}
}

type shelfStageResult struct {
	cluster config.Cluster
	added   int
	left    []string
	// done are the entries a move took into every destination.
	done []config.Reservation
}

// shelfStageCopy puts the picked entries into every destination scope. pick returns the chosen address and whether the
// row is ticked for destination di and entry i. A scope is checked on its own; the same MAC address in several scopes
// is allowed. With move set an entry leaves the shelf only when every destination took it.
func shelfStageCopy(c config.Cluster, dests, keys []string, byKey map[string]shelfEntry, pick func(di, i int) (string, bool), move bool) shelfStageResult {
	res := shelfStageResult{cluster: c}
	res.cluster.Scopes = maps.Clone(c.Scopes)
	tookIn := map[string]int{}
	for di, dest := range dests {
		sc, ok := c.Scopes[dest]
		if !ok {
			res.left = append(res.left, dest+": scope not present in the cluster configuration")
			continue
		}
		var rows []resImportRow
		var rowKeys []string
		for i, k := range keys {
			e, ok := byKey[strings.ToLower(k)]
			ip, ticked := pick(di, i)
			if !ok || !ticked || ip == "" {
				continue
			}
			rows = append(rows, resImportRow{Line: len(rows) + 1, IP: ip, MAC: e.Res.MAC, Host: e.Res.Hostname,
				Descr: e.Res.Description, CID: e.Res.ClientID, Names: strings.Join(e.Res.Names, ","), Lease: e.Res.LeaseTime})
			rowKeys = append(rowKeys, e.Key())
		}
		if len(rows) == 0 {
			continue
		}
		checked := resCheckImport(c, dest, rows)
		all := map[int]bool{}
		for i := range rows {
			all[i] = true
		}
		next, n, left := resApplyImport(sc, checked, all, config.NewReservationID)
		for _, l := range left {
			res.left = append(res.left, dest+": "+l)
		}
		if n == 0 {
			continue
		}
		res.cluster.Scopes[dest] = next
		res.added += n
		for i := range shelfApplied(checked, all) {
			tookIn[rowKeys[i]]++
		}
	}
	if move && len(dests) > 0 {
		var done []shelfEntry
		for k, n := range tookIn {
			if n == len(dests) {
				done = append(done, byKey[k])
			}
		}
		res.cluster = shelfRemove(res.cluster, done)
		for _, e := range done {
			res.done = append(res.done, e.Res)
		}
	}
	return res
}
