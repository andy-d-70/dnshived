package main

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/vlanseen"
	"dnshived/internal/webauth"
)

type vlansSeenRow struct {
	vlanseen.Seen
	Host    string
	Used    string
	Served  bool
	Text    string
	Subnet  string
	AddURL  string
	Probe   bool
	Ignored bool
	LastAge string
	Servers []vlansSeenServer
}

// vlansSeenServer is a DHCP server heard on a VLAN; Ours names the scope when the address is one of this cluster's own.
type vlansSeenServer struct {
	IP     string
	Router string
	Ours   string
}

type vlansSeenData struct {
	Part    bool
	Trunks  []string
	Rows    []vlansSeenRow
	Errs    []string
	NoHosts bool
	CanEdit bool
}

// markIgnored marks the ignored VLANs and moves their rows to the end, keeping the order otherwise.
func markIgnored(rows []vlansSeenRow, ignored []int) []vlansSeenRow {
	for i := range rows {
		rows[i].Ignored = slices.Contains(ignored, rows[i].VLAN)
	}
	slices.SortStableFunc(rows, func(a, b vlansSeenRow) int {
		switch {
		case a.Ignored == b.Ignored:
			return 0
		case a.Ignored:
			return 1
		}
		return -1
	})
	return rows
}

// fetchVLANsSeen calls the probe host's GET /api/v1/vlans-seen.
func fetchVLANsSeen(node NodeConfig) ([]vlanseen.Seen, error) {
	var out struct {
		VLANs []vlanseen.Seen `json:"vlans"`
	}
	status, err := doGet(httpClient, node, "/api/v1/vlans-seen", &out)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d (an older probe host does not have this page)", status)
	}
	return out.VLANs, nil
}

func vlanAge(last int64, now time.Time) string {
	d := now.Sub(time.Unix(last, 0))
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d d ago", int(d.Hours()/24))
}

// vlansSeenRows joins what the probe heard with the scopes already configured.
func vlansSeenRows(c config.Cluster, host string, seen []vlanseen.Seen, now time.Time) []vlansSeenRow {
	byVLAN := map[string][]string{}
	// A probe host may name its trunks differently from the cores: then only the VLAN can be compared.
	type trunkVLAN struct {
		trunk string
		vlan  int
	}
	served, servedVLAN, parents := map[trunkVLAN]bool{}, map[int]bool{}, map[string]bool{}
	for name, sc := range c.Scopes {
		parents[sc.Parent] = true
		if !sc.DNSMasqDisabled {
			served[trunkVLAN{sc.Parent, sc.VLANID}], servedVLAN[sc.VLANID] = true, true
		}
		k := fmt.Sprintf("%s|%d", sc.Parent, sc.VLANID)
		byVLAN[k] = append(byVLAN[k], name)
	}
	own := map[string]string{}
	for name, sc := range c.Scopes {
		add := func(v string) {
			if h, _, _ := strings.Cut(strings.TrimSpace(v), "/"); h != "" {
				own[h] = name
			}
		}
		add(sc.VIP)
		add(sc.NodeIP)
		for _, v := range sc.NodeIPOverrides {
			add(v)
		}
	}
	var rows []vlansSeenRow
	for _, s := range seen {
		r := vlansSeenRow{Seen: s, Host: host, LastAge: vlanAge(s.Last, now), Served: served[trunkVLAN{s.Interface, s.VLAN}] || !parents[s.Interface] && servedVLAN[s.VLAN]}
		for _, sv := range s.Servers {
			r.Servers = append(r.Servers, vlansSeenServer{IP: sv.IP, Router: sv.Router, Ours: own[sv.IP]})
		}
		var used []string
		for k, names := range byVLAN {
			if strings.HasSuffix(k, fmt.Sprintf("|%d", s.VLAN)) {
				used = append(used, names...)
			}
		}
		if len(used) > 0 {
			sortStrings(used)
			r.Used = strings.Join(used, ", ")
		}
		if len(s.Subnets) > 0 {
			r.Subnet = s.Subnets[0].CIDR
		}
		if r.Used == "" {
			q := url.Values{"vlan_id": {fmt.Sprint(s.VLAN)}}
			if r.Subnet != "" {
				q.Set("subnet", r.Subnet)
			}
			r.AddURL = "/scopes/wizard?" + q.Encode()
		}
		r.Probe = s.VLAN >= 2 && s.VLAN <= 4094
		text := []string{r.Used}
		for _, n := range s.Subnets {
			text = append(text, n.CIDR)
		}
		for _, sv := range s.Servers {
			text = append(text, sv.IP, sv.Router)
		}
		r.Text = strings.ToLower(strings.Join(text, " "))
		rows = append(rows, r)
	}
	return rows
}

func vlansSeenTrunks(rows []vlansSeenRow) []string {
	var out []string
	for _, r := range rows {
		if !slices.Contains(out, r.Interface) {
			out = append(out, r.Interface)
		}
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// Not part of the list fragment: a script inserted with innerHTML does not run.
const vlansSeenScript = `<style>tr.vlan-served td,tr[data-ignored] td{opacity:.45}tr[data-ignored] td:last-child{opacity:1}</style>
<script>
(function(){
  var key = 'dnshived_vlans_own_last', trunk = '';
  function apply(){
    var t = document.querySelector('table[data-vlans]');
    if (!t) return;
    var q = function(n){ return document.querySelector('[data-vq="' + n + '"]').value.trim().toLowerCase(); };
    var v = q('vlan'), m = /^(\d+)\s*-\s*(\d+)$/.exec(v), words = q('text').split(/\s+/);
    var own = document.querySelector('[data-vown]').checked, shown = 0;
    var rows = Array.prototype.slice.call(t.tBodies[0].rows);
    rows.forEach(function(r, i){ if (r.dataset.i === undefined) r.dataset.i = i; });
    rows.sort(function(a, b){
      return a.hasAttribute('data-ignored') - b.hasAttribute('data-ignored') ||
        (own ? a.hasAttribute('data-served') - b.hasAttribute('data-served') : 0) || a.dataset.i - b.dataset.i;
    }).forEach(function(r){
      var id = r.dataset.vlan;
      var ok = (!v || (m ? +id >= +m[1] && +id <= +m[2] : id.indexOf(v) === 0)) &&
        (!trunk || r.dataset.trunk === trunk) &&
        words.every(function(w){ return r.dataset.text.indexOf(w) >= 0; });
      r.hidden = !ok;
      if (ok) shown++;
      r.classList.toggle('vlan-served', own && r.hasAttribute('data-served'));
      t.tBodies[0].appendChild(r);
    });
    document.querySelector('[data-vnone]').hidden = shown > 0;
  }
  window.dnshivedVLANs = function(){
    var c = document.querySelector('[data-vown]');
    if (!c) return;
    try { c.checked = localStorage.getItem(key) === '1'; } catch (e) {}
    trunk = '';
    apply();
  };
  document.addEventListener('input', function(e){ if (e.target.closest('[data-vq]')) apply(); });
  document.addEventListener('change', function(e){
    if (!e.target.closest('[data-vown]')) return;
    try { localStorage.setItem(key, e.target.checked ? '1' : '0'); } catch (x) {}
    apply();
  });
  document.addEventListener('click', function(e){
    var b = e.target.closest('[data-vtrunk]');
    if (!b) return;
    trunk = b.dataset.vtrunk;
    document.querySelectorAll('[data-vtrunk]').forEach(function(x){ x.classList.toggle('sel', x === b); });
    apply();
  });
  window.dnshivedVLANs();
})();
</script>`

var vlansSeenTmpl = template.Must(newTemplate("vlans-seen").Parse(`{{if not .Part}}<!doctype html>
<title>dnshived-web — VLANs seen</title>
` + styleHTML + `
` + navHTML + `
<h1>VLANs seen</h1>
<p><a href="/probes">&larr; back to Probes</a></p>
<p class="dim">What the probe host hears on its trunk, without sending anything: VLAN tags, DHCP servers answering there and the networks the addresses point to. A VLAN without a scope can be turned into one; the wizard opens with the VLAN and the network filled in, and nothing is saved until you finish it.</p>
{{end}}{{if .NoHosts}}<p class="dim">No probe host is configured.</p>{{end}}
{{range .Errs}}<p class="warn" title="The probe host did not answer GET /api/v1/vlans-seen.">{{.}}</p>{{end}}
{{if .Rows}}<div class="listbar">
<input type="search" data-vq="vlan" placeholder="VLAN: 120 or 100-199" aria-label="Filter by VLAN" style="width:12rem">
<input type="search" data-vq="text" placeholder="Filter: network, DHCP server, scope…" aria-label="Filter by network, DHCP server or scope">
<button type="button" class="lchip sel" data-vtrunk="">All trunks</button>{{range .Trunks}}
<button type="button" class="lchip" data-vtrunk="{{.}}">{{.}}</button>{{end}}
<span class="grow"></span>
<label title="VLANs with an enabled scope of this cluster are greyed out and listed last."><input type="checkbox" data-vown> Scopes we serve last</label>
</div>
<p class="dim" data-vnone hidden>No VLAN matches the filter.</p>
<table class="list" data-vlans style="width:100%;table-layout:fixed">
<colgroup><col style="width:6rem"><col style="width:8rem"><col style="width:10rem"><col><col style="width:16rem"><col style="width:8rem"><col style="width:32rem"></colgroup>
<thead><tr><th>VLAN</th><th>Interface</th><th>Network</th><th>DHCP server</th><th>Scope</th><th>Last heard</th><th></th></tr></thead>
<tbody>{{range .Rows}}<tr data-vlan="{{.VLAN}}" data-trunk="{{.Interface}}" data-text="{{.Text}}"{{if .Served}} data-served{{end}}{{if .Ignored}} data-ignored{{end}}>
<td>{{.VLAN}}</td><td>{{.Interface}}</td>
<td title="{{range .Subnets}}{{.CIDR}} ({{.Hosts}} hosts, from {{if eq .Source "dhcp"}}a DHCP reply{{else}}ARP/addresses: a /24 guess{{end}}) {{end}}">{{if .Subnet}}{{.Subnet}}{{else}}<span class="dim">unknown</span>{{end}}</td>
<td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{range .Servers}}{{.IP}}{{if .Ours}} is this cluster (scope {{.Ours}}){{end}}{{if .Router}} router {{.Router}}{{end}}; {{end}}">{{range .Servers}}{{if .Ours}}<a href="/scopes/{{.Ours}}" title="Served by this cluster: scope {{.Ours}}">{{.IP}}</a>{{else}}{{.IP}}{{end}} {{else}}<span class="dim">none heard</span>{{end}}</td>
<td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{.Used}}">{{if .Ignored}}<span class="dim" title="Marked as ignored: listed last. Serving and probing are not affected.">ignored</span> {{end}}{{if .Used}}{{.Used}}{{else}}<span class="dim">no scope yet</span>{{end}}</td>
<td style="white-space:nowrap">{{.LastAge}}</td>
<td style="white-space:nowrap">{{if not .Ignored}}{{if .Probe}}<form method="post" action="/probes/vlans/scope" style="display:inline"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}"><button type="submit" class="btn-primary" title="Sends one DHCPDISCOVER on this VLAN and shows who answers. No lease is taken.">Probe DHCP</button></form> <form method="post" action="/probes/vlans/clients" style="display:inline"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}"><input type="hidden" name="network" value="{{.Subnet}}"><button type="submit" class="lbtn" title="Search this VLAN for the clients that are on it now. Nothing is sent until you press Find on the next page.">Clients…</button></form> {{end}}{{if .AddURL}}<a class="lbtn" href="{{.AddURL}}">Add a scope…</a>{{end}}{{end}}{{if $.CanEdit}} <form method="post" action="/probes/vlans/ignore" style="display:inline"><input type="hidden" name="vlan" value="{{.VLAN}}">{{if .Ignored}}<button type="submit" class="lbtn" title="Show VLAN {{.VLAN}} in its normal place again.">Undo ignore</button>{{else}}<input type="hidden" name="ignore" value="on"><button type="submit" class="lbtn" title="For a VLAN you know and will not move here: VLAN {{.VLAN}} is greyed out and listed last, on every trunk.">Ignore</button>{{end}}</form>{{end}}</td>
</tr>{{end}}</tbody></table>
{{else if not .NoHosts}}<p class="dim">Nothing heard yet. The probe host listens on the trunk interfaces it is configured with; give it a few minutes of traffic.</p>{{end}}
{{if not .Part}}` + vlansSeenScript + `{{end}}
`))

func handleVLANsSeen(ref *configRef, store *webauth.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := ref.Load()
		data := vlansSeenData{NoHosts: len(cfg.ProbeHosts) == 0, Part: r.URL.Query().Get("part") == "1"}
		if !data.NoHosts {
			c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
			if err != nil {
				http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
				return
			}
			now := time.Now()
			for _, h := range cfg.ProbeHosts {
				seen, err := fetchVLANsSeen(h)
				if err != nil {
					data.Errs = append(data.Errs, h.Addr+": "+err.Error())
					continue
				}
				data.Rows = append(data.Rows, vlansSeenRows(c, h.Addr, seen, now)...)
			}
		}
		data.Trunks = vlansSeenTrunks(data.Rows)
		data.Rows = markIgnored(data.Rows, store.Ignored())
		if u, ok := userFromContext(r); ok {
			data.CanEdit = u.HasPermission(webauth.PermEditScopes)
		}
		renderTemplate(w, vlansSeenTmpl, data, "vlans-seen")
	}
}

// handleVLANIgnore marks or unmarks a seen VLAN as ignored for every web instance.
func handleVLANIgnore(repl *authSync, ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vlan, err := strconv.Atoi(r.FormValue("vlan"))
		if err != nil || vlan < 0 || vlan > 4094 {
			http.Error(w, "vlan must be a number from 0 to 4094", http.StatusBadRequest)
			return
		}
		ignore := r.FormValue("ignore") == "on"
		if err := repl.change(func(d *webauth.Store) error {
			webauth.SetIgnored(d, vlan, ignore)
			return nil
		}); err != nil {
			http.Error(w, "not saved: "+err.Error(), http.StatusConflict)
			return
		}
		user, _ := userFromContext(r)
		auditAll(ref.Load(), user.Name, "vlan.ignore", fmt.Sprintf("set ignored=%t for seen VLAN %d", ignore, vlan))
		http.Redirect(w, r, "/probes/vlans", http.StatusSeeOther)
	}
}
