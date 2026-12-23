// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"dnshived/internal/config"
)

// Reservations and leases are selected by address: it is unique within a scope.

type reservationRow struct {
	Hostname, IP, MAC, ClientID, Names, Lease, ID, Description string
	// Client is the name the client sends, Given every name set for it.
	Client, Given string
}

func reservationRows(reservations []config.Reservation) []reservationRow {
	rows := make([]reservationRow, 0, len(reservations))
	for _, r := range reservations {
		lease := r.LeaseTime
		if lease == "" {
			lease = "scope"
		}
		rows = append(rows, reservationRow{Hostname: r.Hostname, IP: r.IP, MAC: r.MAC, ClientID: r.ClientID,
			Names: strings.Join(r.Names, ", "), Lease: lease, ID: r.ID, Description: r.Description})
	}
	return rows
}

func (d scopeDetailData) ReservationRows() []reservationRow {
	rows := reservationRows(d.EditScope.Reservations)
	clients := make(map[string]string, len(d.Leases))
	for _, l := range d.Leases {
		clients[strings.ToLower(l.MAC)] = l.HostnameDisplay
	}
	for i := range rows {
		mac := strings.ToLower(rows[i].MAC)
		rows[i].Client, rows[i].Given = clients[mac], d.Names.Given[mac]
	}
	return rows
}

// DynamicLeases are the leases no reservation covers; a never-expiring one is listed too, without actions.
func (d scopeDetailData) DynamicLeases() []leaseRow {
	reserved := map[string]bool{}
	for _, r := range d.EditScope.Reservations {
		reserved[strings.ToLower(r.MAC)] = true
		reserved[r.IP] = true
	}
	return slices.DeleteFunc(slices.Clone(d.Leases), func(l leaseRow) bool { return reserved[strings.ToLower(l.MAC)] || reserved[l.IP] })
}

// GivenNames are the names set for the device with mac.
func (d scopeDetailData) GivenNames(mac string) string { return d.Names.Given[strings.ToLower(mac)] }

// ShelfNames are the extra names of its shelf entry.
func (d scopeDetailData) ShelfNames(mac string) string { return d.Names.Shelf[strings.ToLower(mac)] }

const leaseSectionsHTML = `{{define "lease-sections"}}{{$scope := .Scope}}
<details class="sc-sec" data-sec="reservations" id="reservations" open><summary>Static reservations ({{len .ReservationRows}})</summary>
<div class="listbar">
<a class="lbtn primary" href="/shelf?dest={{$scope}}" title="pick reservations kept on the shelf and copy them into this scope">Add from shelf{{if .ShelfCount}} ({{.ShelfCount}}){{end}}</a>
<details class="row-menu"><summary aria-haspopup="menu" title="import or export reservations">&#9776;</summary><div class="row-menu-list" role="menu">
<a role="menuitem" href="/scopes/{{$scope}}/import" title="add reservations from pasted lines, a CSV file or a pfSense export">Import reservations&hellip;</a>
{{if .ReservationRows}}<a role="menuitem" href="/scopes/{{$scope}}/reservations/export" title="all reservations of this scope as CSV, in the layout the import reads">Export CSV</a>{{end}}
</div></details>
{{with .ReservationRows}}<input type="search" data-list-q="res-{{$scope}}" placeholder="Filter: name, IP, MAC…" aria-label="Filter reservations">
<span class="grow"></span>
<form class="selform" data-sel="res-{{$scope}}" method="post" action="/scopes/{{$scope}}/reservations/bulk" hidden>
<span class="sel-count"></span>
<button class="lbtn" type="submit" name="action" value="ping" data-keep>Ping</button>
<button class="lbtn" type="button" data-ntest-sel="res-{{$scope}}">Test names</button>
<button class="lbtn caution" type="submit" name="action" value="delete" data-confirm="Stage deleting %d reservation(s)? A backup is taken first.">Delete&hellip;</button>
<button class="lbtn" type="submit" name="action" value="shelve" data-confirm="Move %d reservation(s) to the shelf? They stop working until copied back to a scope." title="keeps them on the reservation shelf; one pending change">Shelve&hellip;</button>
<button class="lbtn" type="submit" name="action" value="export" data-keep>Export</button>
<button class="lbtn sel-clear" type="button">Clear</button>
</form>
<a href="#" class="allsel" data-sel="res-{{$scope}}">select all shown</a>{{end}}
</div>
{{with .ReservationRows}}<div class="table-wrap"><table class="list-table client-list" border="1" cellpadding="4" cellspacing="0">
<colgroup><col class="sel-col"><col style="width:16%"><col style="width:12%"><col style="width:15%"><col style="width:18%"><col style="width:15%"><col style="width:8%"><col style="width:13%"><col style="width:3.5rem"></colgroup>
<thead><tr><th class="sel-cell"><input type="checkbox" class="pagesel" data-sel="res-{{$scope}}" aria-label="Select the shown reservations"></th><th data-col="name">Hostname</th><th data-col="ip">IP</th><th data-col="mac">MAC</th><th data-col="cid">Client ID</th><th data-col="names">Extra names</th><th data-col="lease">Lease</th><th data-col="id">ID</th><th></th></tr></thead>
<tbody data-list="res-{{$scope}}" data-sort="ip" data-pager="10,25,50,100,all" data-pager-key="reservations">
{{range .}}<tr data-name="{{.Hostname}}" data-ip="{{.IP}}" data-mac="{{.MAC}}" data-cid="{{.ClientID}}" data-names="{{.Names}}" data-lease="{{.Lease}}" data-id="{{.ID}}" data-descr="{{.Description}}" data-tn="{{or .Given .Hostname}}" data-tw="{{.IP}}" data-tscope="{{$scope}}">
<td class="sel-cell"><input type="checkbox" class="rowsel" data-sel="res-{{$scope}}" value="{{.IP}}" aria-label="Select {{.IP}}"></td>
<td data-nt-cell title="{{if .Client}}{{.Client}}{{if .Given}} ({{.Given}}){{end}}{{else}}{{.Given}}{{end}}{{if .Description}} — {{.Description}}{{end}}"><span class="ping-led"></span>{{if .Client}}{{.Client}}{{if .Given}} <span class="dim">({{.Given}})</span>{{end}}{{else}}{{or .Given "—"}}{{end}}</td><td>{{.IP}}</td><td>{{.MAC}}</td><td title="{{.ClientID}}">{{or .ClientID "—"}}</td><td title="{{.Names}}">{{or .Names "—"}}</td><td>{{.Lease}}</td><td title="{{.ID}}">{{or .ID "—"}}</td>
<td style="text-align:center"><details class="row-menu"><summary aria-haspopup="menu" title="actions for {{.IP}}">&#9776;</summary><div class="row-menu-list" role="menu">
<button type="button" role="menuitem" data-res data-mode="edit" data-scope="{{$scope}}" data-mac="{{.MAC}}" data-ip="{{.IP}}" data-name="{{.Hostname}}" data-cid="{{.ClientID}}" data-names="{{.Names}}" data-descr="{{.Description}}">Edit…</button>
<button type="button" role="menuitem" data-ntest title="The probe host asks DNS for the names of this entry">Test name</button>
<form method="post" action="/scopes/{{$scope}}/reservations/change-mac" onsubmit="var m=prompt('New MAC address for {{.IP}} (the reservation keeps its identity, address and names; staged as a pending change):','');if(!m)return false;this.new_mac.value=m;return true"><input type="hidden" name="mac" value="{{.MAC}}"><input type="hidden" name="new_mac"><button type="submit" role="menuitem">Change MAC…</button></form>
<form method="post" action="/scopes/{{$scope}}/reservations/bulk"><input type="hidden" name="name" value="{{.IP}}"><input type="hidden" name="action" value="ping"><button type="submit" role="menuitem">Ping</button></form>
<form method="post" action="/scopes/{{$scope}}/reservations/delete" onsubmit="return confirm('Remove reservation {{.MAC}} from {{$scope}}? Stages the removal as a pending change on every configured node.')"><input type="hidden" name="mac" value="{{.MAC}}"><button type="submit" role="menuitem" class="danger">Delete…</button></form>
</div></details></td></tr>
{{end}}</tbody></table></div>
<script type="application/json" id="all-res-{{$scope}}">[]</script>
{{else}}<p class="dim">(no static reservations for this scope)</p>{{end}}
</details>
{{$target := .TargetNode}}
<details class="sc-sec" data-sec="leases" id="leases" open><summary>Dynamic leases ({{len .DynamicLeases}})</summary>
{{with .DynamicLeases}}
<div class="listbar">
<input type="search" data-list-q="lease-{{$scope}}" placeholder="Filter: name, IP, MAC…" aria-label="Filter leases">
<span class="grow"></span>
<form class="selform" data-sel="lease-{{$scope}}" method="post" action="/scopes/{{$scope}}/leases/bulk" hidden>
<span class="sel-count"></span>
<button class="lbtn" type="submit" name="action" value="ping" data-keep>Ping</button>
<button class="lbtn" type="button" data-ntest-sel="lease-{{$scope}}">Test names</button>
<button class="lbtn" type="submit" name="action" value="make-static" data-confirm="Stage %d lease(s) as reservations?" title="one pending change; taken addresses and names are skipped and listed">Make static</button>
<button class="lbtn" type="submit" name="action" value="shelf" data-confirm="Add %d lease(s) to the reservation shelf?" title="keeps address, MAC and name on the shelf for later; the leases are not touched">Add to shelf</button>
<button class="lbtn caution" type="submit" name="action" value="release-check" data-keep title="pings first and asks">Release&hellip;</button>
<button class="lbtn" type="submit" name="action" value="export" data-keep>Export</button>
<button class="lbtn sel-clear" type="button">Clear</button>
</form>
<a href="#" class="allsel" data-sel="lease-{{$scope}}">select all shown</a>
</div>
<div class="table-wrap"><table class="list-table client-list" border="1" cellpadding="4" cellspacing="0">
<colgroup><col class="sel-col"><col style="width:24%"><col style="width:16%"><col style="width:18%"><col style="width:22%"><col style="width:18%"><col style="width:3.5rem"></colgroup>
<thead><tr><th class="sel-cell"><input type="checkbox" class="pagesel" data-sel="lease-{{$scope}}" aria-label="Select the shown leases"></th><th data-col="name">Hostname</th><th data-col="ip">IP</th><th data-col="mac">MAC</th><th data-col="cid">Client ID</th><th data-col="exp">Expires</th><th></th></tr></thead>
<tbody data-list="lease-{{$scope}}" data-sort="ip" data-pager="10,25,50,100,all" data-pager-key="leases">
{{range .}}<tr data-name="{{.Hostname}}" data-ip="{{.IP}}" data-mac="{{.MAC}}" data-cid="{{.ClientID}}" data-exp="{{.Expiry}}" data-tn="{{or ($.GivenNames .MAC) .Hostname}}" data-tw="{{.IP}}" data-tscope="{{$scope}}">
<td class="sel-cell"><input type="checkbox" class="rowsel" data-sel="lease-{{$scope}}" value="{{.IP}}" aria-label="Select {{.IP}}"></td>
<td data-nt-cell title="{{if .Hostname}}{{.Hostname}}{{with $.GivenNames .MAC}} ({{.}}){{end}}{{else}}{{$.GivenNames .MAC}}{{end}}"><span class="ping-led"></span>{{if .HostnameDisplay}}{{.HostnameDisplay}}{{with $.GivenNames .MAC}} <span class="dim">({{.}})</span>{{end}}{{else}}{{or ($.GivenNames .MAC) "—"}}{{end}}</td><td>{{.IP}}</td><td>{{.MAC}}</td><td title="{{.ClientID}}">{{or .ClientID "—"}}</td><td{{if .Static}} class="dim"{{end}}>{{.Expiry}}</td>
<td style="text-align:center"><details class="row-menu"><summary aria-haspopup="menu" title="actions for {{.IP}}">&#9776;</summary><div class="row-menu-list" role="menu">
<form method="post" action="/scopes/{{$scope}}/leases/bulk"><input type="hidden" name="name" value="{{.IP}}"><input type="hidden" name="action" value="ping"><button type="submit" role="menuitem">Ping</button></form>
<form method="post" action="/scopes/{{$scope}}/leases/bulk"><input type="hidden" name="name" value="{{.IP}}"><input type="hidden" name="action" value="shelf"><button type="submit" role="menuitem">Add to shelf</button></form>
<button type="button" role="menuitem" data-ntest title="The probe host asks DNS for the names of this entry">Test name</button>
<button type="button" role="menuitem" data-devnames data-mac="{{.MAC}}" data-ip="{{.IP}}" data-names="{{$.ShelfNames .MAC}}" data-back="scope:{{$scope}}">DNS names…</button>
{{if not .Static}}<button type="button" role="menuitem" class="make-static" data-mac="{{.MAC}}" data-ip="{{.IP}}" data-host="{{.Hostname}}">Make static…</button>
<form method="post" action="/scopes/{{$scope}}/leases/release" onsubmit="return confirm('Release lease {{.IP}} ({{.MAC}})? The client will need to re-request an address.')"><input type="hidden" name="mac" value="{{.MAC}}"><input type="hidden" name="ip" value="{{.IP}}"><button type="submit" role="menuitem" class="danger">Release…</button></form>{{end}}
</div></details></td></tr>
{{end}}</tbody></table></div>
<script type="application/json" id="all-lease-{{$scope}}">[]</script>
<dialog id="static-dialog" class="sel-dialog"><form method="post" action="/scopes/{{$scope}}/reservations">
<h3 style="margin:0 0 .6rem">Make this lease static</h3>
<input type="hidden" name="mac"><p><label>IP <input type="text" name="ip" size="15" required></label></p><p><label>Hostname <input type="text" name="hostname" size="20"></label></p>
<div class="sel-actions"><button type="button" class="lbtn" data-close>Cancel</button><button type="submit" class="lbtn primary">Stage reservation</button></div></form></dialog>
<script>
document.addEventListener('click',function(e){
 var d=document.getElementById('static-dialog'),b=e.target.closest('.make-static');
 if(b){var f=d.querySelector('form');f.mac.value=b.dataset.mac;f.ip.value=b.dataset.ip;f.hostname.value=b.dataset.host;d.showModal()}
 else if(e.target.closest('#static-dialog [data-close]'))d.close();
});
</script>
{{else}}<p class="dim">(no active leases on {{$target}})</p>{{end}}
</details>
` + resDialogHTML + devNamesDialogHTML + pingLEDHTML + nameTestHTML + selectionHTML + clientListHTML + rowMenuScriptHTML + `{{end}}`

// pingLEDHTML keeps a ping on the page. Without script the forms post as before and show the result page.
const pingLEDHTML = `<style>
.ping-led{display:inline-block;width:.6rem;height:.6rem;border-radius:50%;margin-right:.45rem;vertical-align:baseline}
.ping-led[data-ping=wait]{background:var(--muted,#888);animation:ping-wait 1s infinite alternate}
.ping-led[data-ping=ok]{background:#22a047;box-shadow:0 0 5px #22a047}
.ping-led[data-ping=no]{background:#d33a3a}
.ping-led[data-ping=err]{background:transparent;box-shadow:inset 0 0 0 2px var(--muted,#888)}
@keyframes ping-wait{to{opacity:.25}}
</style>
<script>
(function(){
if(window.dhPing)return;window.dhPing=1;
function led(sel,ip,state,text){
 document.querySelectorAll('input.rowsel[data-sel="'+sel+'"]').forEach(function(b){
  if(b.value!==ip)return;
  var l=b.closest('tr').querySelector('.ping-led');if(l){l.dataset.ping=state;l.title=text}
 });
}
document.addEventListener('submit',function(e){
 var f=e.target,url=f.getAttribute&&f.getAttribute('action');
 if(!url||!/\/(leases|reservations)\/bulk$/.test(url))return;
 var sel,ips,body=new URLSearchParams();
 if(f.classList.contains('selform')){
  if(!e.submitter||e.submitter.value!=='ping')return;
  sel=f.dataset.sel;
  try{ips=JSON.parse(sessionStorage.getItem('sel:'+sel)||'[]')}catch(x){return}
 }else{
  var a=f.querySelector('input[name="action"]'),n=f.querySelector('input[name="name"]'),tr=f.closest('tr'),b=tr&&tr.querySelector('input.rowsel');
  if(!a||a.value!=='ping'||!n||!b)return;
  sel=b.dataset.sel;ips=[n.value];
  var m=f.closest('details');if(m)m.open=false;
 }
 if(!ips.length)return;
 e.preventDefault();e.stopImmediatePropagation();
 body.append('action','ping');
 ips.forEach(function(ip){body.append('name',ip);led(sel,ip,'wait','pinging…')});
 fetch(url,{method:'POST',body:body,headers:{Accept:'application/json'},credentials:'same-origin'}).then(function(r){
  if(r.redirected||r.status===401)throw new Error('you are logged out, reload the page');
  if(!r.ok||(r.headers.get('Content-Type')||'').indexOf('application/json')!==0)throw new Error(r.ok?'the entry is gone, reload the page':'status '+r.status);
  return r.json();
 }).then(function(res){
  ips.forEach(function(ip){
   if(res[ip]==='answers')led(sel,ip,'ok','answers ping');
   else if(res[ip]==='no answer')led(sel,ip,'no','no ping reply (the device may block ICMP)');
   else led(sel,ip,'err',res[ip]||'not pinged: the entry is gone, reload the page');
  });
 }).catch(function(x){ips.forEach(function(ip){led(sel,ip,'err','ping failed: '+x.message)})});
},true);
})();
</script>`

var scopeNoticeTmpl = template.Must(newTemplate("scope-notice").Parse(`<!doctype html>
<title>dnshived-web — {{.Scope}}</title>
` + styleHTML + navHTML + `
<div class="pagehead"><h1>{{.Title}}</h1></div>
<section class="card pend-card">
{{with .Note}}<p>{{.}}</p>{{end}}
{{if .Rows}}<div class="table-wrap"><table class="list-table" border="1" cellpadding="4"><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Result</th></tr>
{{range .Rows}}<tr><td class="mono">{{.IP}}</td><td>{{.Hostname}}</td><td class="mono">{{.MAC}}</td><td{{if .Alert}} class="warn"{{end}}>{{.Result}}</td></tr>
{{end}}</table></div>{{end}}
<form method="post" action="/scopes/{{.Scope}}/leases/bulk">{{range .Rows}}{{if $.Release}}<input type="hidden" name="name" value="{{.IP}}">{{end}}{{end}}
<p class="form-actions"><a href="/scopes/{{.Scope}}" class="btn-cancel">{{if .Release}}Cancel{{else}}Back to the scope{{end}}</a>{{if .Release}}<button type="submit" name="action" value="release" class="btn-danger">Release {{len .Rows}}</button>{{end}}</p></form>
</section>
`))

type noticeRow struct {
	IP, Hostname, MAC, Result string
	Alert                     bool
}

type scopeNotice struct {
	Scope, Title, Note string
	Rows               []noticeRow
	// Release asks for the confirmation of a release of the listed rows.
	Release bool
}

// csvField keeps a spreadsheet from reading a value a client chose as a formula.
func csvField(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func writeCSV(w http.ResponseWriter, name string, header []string, rows [][]string) {
	var b bytes.Buffer
	cw := csv.NewWriter(&b)
	_ = cw.Write(header) // writes to memory cannot fail
	for _, r := range rows {
		for i := range r {
			r[i] = csvField(r[i])
		}
		_ = cw.Write(r)
	}
	cw.Flush()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b.Bytes()) // the client went away; nothing to report to
}

// pingScope asks node to ping the addresses, in portions the node accepts.
func pingScope(node NodeConfig, scope string, ips []string) (map[string]string, error) {
	out := make(map[string]string, len(ips))
	for part := range slices.Chunk(ips, 256) {
		body, err := json.Marshal(map[string][]string{"ips": part})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/leases/"+url.PathEscape(scope)+"/ping", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if node.AdminToken != "" {
			req.Header.Set("Authorization", "Bearer "+node.AdminToken)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		var reply struct {
			Results map[string]string `json:"results"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&reply)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("the node answered status %d (an older version cannot ping)", resp.StatusCode)
		}
		if err != nil {
			return nil, err
		}
		maps.Copy(out, reply.Results)
	}
	return out, nil
}

var hostLabelRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// staticFromLeases adds a reservation for every given lease that does not conflict with an existing one. What is
// left out, or reserved without its name, is reported.
func staticFromLeases(sc config.ScopeConfig, leases []leaseRow, newID func() string) (config.ScopeConfig, int, []noticeRow) {
	sc.Reservations = slices.Clone(sc.Reservations)
	names := map[string]bool{}
	for _, r := range sc.Reservations {
		for _, n := range r.DNSNames() {
			names[strings.ToLower(n)] = true
		}
	}
	added := 0
	var notes []noticeRow
	for _, l := range leases {
		note := noticeRow{IP: l.IP, Hostname: l.Hostname, MAC: l.MAC, Alert: true}
		host := l.Hostname
		err := checkReservationAddress(sc, l.MAC, l.IP)
		switch {
		case reservationExists(sc, l.MAC):
			err = errors.New("this MAC has a reservation already")
		case err == nil && host != "" && !hostLabelRe.MatchString(host):
			note.Result, host = "reserved without its name: not a valid host name", ""
		case err == nil && names[strings.ToLower(host)]:
			note.Result, host = "reserved without its name: the name is taken", ""
		}
		if err != nil {
			note.Result = "skipped: " + err.Error()
			notes = append(notes, note)
			continue
		}
		if note.Result != "" {
			notes = append(notes, note)
		}
		if host != "" {
			names[strings.ToLower(host)] = true
		}
		sc.Reservations = append(sc.Reservations, config.Reservation{MAC: l.MAC, IP: l.IP, Hostname: host, ID: newID()})
		added++
	}
	return sc, added, notes
}

// scopeLeases returns the dynamic leases of the scope with the given addresses, and the node that serves it.
func scopeLeases(cfg *WebConfig, scope string, ips []string) (NodeConfig, []leaseRow, error) {
	target := findScopeTargetNode(fetchAllStatus(cfg, nodesIncludingSelf(cfg)), scope)
	if target == nil {
		return NodeConfig{}, nil, errors.New("no reachable node currently serves this scope")
	}
	leases, err := fetchDnsmasqLeases(*target, scope)
	if err != nil {
		return NodeConfig{}, nil, err
	}
	want := make(map[string]bool, len(ips))
	for _, ip := range ips {
		want[ip] = true
	}
	var rows []leaseRow
	for _, l := range leases {
		if want[l.IP] {
			rows = append(rows, leaseRow{MAC: l.MAC, IP: l.IP, Hostname: l.Hostname, ClientID: l.ClientID, Static: l.NeverExpires})
		}
	}
	return *target, rows, nil
}

func pingRows(node NodeConfig, scope string, rows []noticeRow) error {
	ips := make([]string, len(rows))
	for i := range rows {
		ips[i] = rows[i].IP
	}
	results, err := pingScope(node, scope, ips)
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i].Result = results[rows[i].IP]
		rows[i].Alert = rows[i].Result == "answers"
	}
	return nil
}

func wantsJSON(r *http.Request) bool { return r.Header.Get("Accept") == "application/json" }

func writePingJSON(w http.ResponseWriter, rows []noticeRow) {
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		out[row.IP] = row.Result
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out) // the client went away; nothing to report to
}

func handleLeasesBulk(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		scope, action, ips := r.PathValue("name"), r.PostForm.Get("action"), sortedUnique(r.PostForm["name"])
		if len(ips) == 0 {
			http.Error(w, "no lease is selected", http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		node, leases, err := scopeLeases(cfg, scope, ips)
		if err != nil {
			http.Error(w, "leases: "+err.Error(), http.StatusBadGateway)
			return
		}
		if action == "make-static" || action == "release" || action == "release-check" {
			leases = slices.DeleteFunc(leases, func(l leaseRow) bool { return l.Static })
		}
		if len(leases) == 0 {
			renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: scope, Title: "Leases", Note: "None of the selected leases can take this action: they are gone, or never expire."}, "leases")
			return
		}
		if action == "shelf" {
			leasesToShelf(w, r, cfg, scope, leases)
			return
		}
		notice := scopeNotice{Scope: scope}
		for _, l := range leases {
			notice.Rows = append(notice.Rows, noticeRow{IP: l.IP, Hostname: l.Hostname, MAC: l.MAC})
		}
		switch action {
		case "export":
			rows := make([][]string, len(leases))
			for i, l := range leases {
				rows[i] = []string{l.IP, l.Hostname, l.MAC, l.ClientID}
			}
			writeCSV(w, scope+"-leases", []string{"ip", "hostname", "mac", "client_id"}, rows)
			return
		case "ping", "release-check":
			if err := pingRows(node, scope, notice.Rows); err != nil {
				http.Error(w, "ping: "+err.Error(), http.StatusBadGateway)
				return
			}
			if action == "ping" && wantsJSON(r) {
				writePingJSON(w, notice.Rows)
				return
			}
			notice.Title = "Ping: " + scope
			notice.Note = "No answer does not mean the device is gone: many ignore ping."
			if action == "release-check" {
				notice.Title, notice.Release = fmt.Sprintf("Release %d lease(s) of %s?", len(leases), scope), true
				notice.Note = "Runs at once, not through Pending changes. The clients have to ask for an address again. No ping answer does not mean the device is gone."
			}
		case "release":
			notice.Title = "Release: " + scope
			for i, l := range leases {
				notice.Rows[i].Result = "released"
				if err := releaseLease(node, scope, l.MAC, l.IP); err != nil {
					notice.Rows[i].Result, notice.Rows[i].Alert = "not released: "+err.Error(), true
				}
			}
		case "make-static":
			c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
			if err != nil {
				http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
				return
			}
			sc, ok := c.Scopes[scope]
			if !ok {
				http.Error(w, "scope not present in cluster config: "+scope, http.StatusNotFound)
				return
			}
			next, added, notes := staticFromLeases(sc, leases, config.NewReservationID)
			if added == 0 {
				renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: scope, Title: "Nothing staged", Rows: notes}, "leases")
				return
			}
			user, _ := userFromContext(r)
			id, err := bulkResults.put(bulkResult{user: user.Name, Done: fmt.Sprintf("%d reservation(s) staged", added), Skipped: noticeTexts(notes)})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload := clusterPushPayloadFrom(c)
			payload.Scopes = maps.Clone(c.Scopes)
			payload.Scopes[scope] = next
			pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/"+scope+"?bulk="+id, "back to the scope")
			return
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
			return
		}
		renderTemplate(w, scopeNoticeTmpl, notice, "leases")
	}
}

func noticeTexts(rows []noticeRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.IP + " " + r.Hostname + ": " + r.Result
	}
	return out
}

// withoutReservations splits the scope's reservations into those kept and those with one of the addresses.
func withoutReservations(reservations []config.Reservation, ips []string) (kept, removed []config.Reservation) {
	want := make(map[string]bool, len(ips))
	for _, ip := range ips {
		want[ip] = true
	}
	for _, r := range reservations {
		if want[r.IP] {
			removed = append(removed, r)
		} else {
			kept = append(kept, r)
		}
	}
	return kept, removed
}

func handleReservationsBulk(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		scope, action, ips := r.PathValue("name"), r.PostForm.Get("action"), r.PostForm["name"]
		cfg := ref.Load()
		nodes := nodesIncludingSelf(cfg)
		c, _, _, err := currentEditableConfig(nodes)
		if err != nil {
			http.Error(w, "fetch current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		sc, ok := c.Scopes[scope]
		if !ok {
			http.Error(w, "scope not present in cluster config: "+scope, http.StatusNotFound)
			return
		}
		kept, picked := withoutReservations(sc.Reservations, ips)
		if len(picked) == 0 {
			renderTemplate(w, scopeNoticeTmpl, scopeNotice{Scope: scope, Title: "Reservations", Note: "None of the selected reservations exists any more."}, "reservations")
			return
		}
		switch action {
		case "export":
			rows := make([][]string, len(picked))
			for i, p := range reservationRows(picked) {
				rows[i] = []string{p.IP, p.Hostname, p.MAC, p.ClientID, p.Names, p.Lease, p.ID, p.Description}
			}
			writeCSV(w, scope+"-reservations", []string{"ip", "hostname", "mac", "client_id", "names", "lease_time", "id", "description"}, rows)
		case "ping":
			target := findScopeTargetNode(fetchAllStatus(cfg, nodes), scope)
			if target == nil {
				http.Error(w, "no reachable node currently serves this scope", http.StatusBadGateway)
				return
			}
			notice := scopeNotice{Scope: scope, Title: "Ping: " + scope, Note: "No answer does not mean the device is gone: many ignore ping."}
			for _, p := range picked {
				notice.Rows = append(notice.Rows, noticeRow{IP: p.IP, Hostname: p.Hostname, MAC: p.MAC})
			}
			if err := pingRows(*target, scope, notice.Rows); err != nil {
				http.Error(w, "ping: "+err.Error(), http.StatusBadGateway)
				return
			}
			if wantsJSON(r) {
				writePingJSON(w, notice.Rows)
				return
			}
			renderTemplate(w, scopeNoticeTmpl, notice, "reservations")
		case "shelve":
			base := replicatedBase(c)
			user, _ := userFromContext(r)
			shelved, n, left, err := shelveNow(nodes, user.Name, c, scope, ips)
			if err != nil {
				http.Error(w, "nothing was shelved: "+err.Error(), http.StatusBadGateway)
				return
			}
			payload := clusterPushPayloadOn(base, shelved)
			id, err := bulkResults.put(bulkResult{user: user.Name, Done: fmt.Sprintf("%d reservation(s) moved to the shelf", n), Skipped: left})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/"+url.PathEscape(scope)+"?bulk="+id, "back to the scope")
		case "delete":
			if c.BackupPassword == "" {
				http.Error(w, "no backup password is set: set one on the Backup page first, a delete of several reservations always takes a backup", http.StatusConflict)
				return
			}
			made, failed := createBackups(nodes, c.BackupReplicateToPeers, func(n NodeConfig) error {
				return createBackupOnNode(n, c.BackupPassword, fmt.Sprintf("before deleting %d reservations of %s", len(picked), scope))
			})
			if made == 0 {
				http.Error(w, "no backup could be made, nothing was deleted: "+strings.Join(failed, "; "), http.StatusBadGateway)
				return
			}
			sc.Reservations = kept
			payload := clusterPushPayloadFrom(c)
			payload.Scopes = maps.Clone(c.Scopes)
			payload.Scopes[scope] = sc
			user, _ := userFromContext(r)
			pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/"+scope, "back to the scope")
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}
}
