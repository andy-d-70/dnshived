package main

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/vlanseen"
)

type vlansSeenRow struct {
	vlanseen.Seen
	Host    string
	Used    string
	Subnet  string
	AddURL  string
	Probe   bool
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
	Rows    []vlansSeenRow
	Errs    []string
	NoHosts bool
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
	for name, sc := range c.Scopes {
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
		r := vlansSeenRow{Seen: s, Host: host, LastAge: vlanAge(s.Last, now)}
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
			for _, sv := range r.Servers {
				r.Probe = r.Probe || (sv.Ours == "" && s.VLAN >= 2)
			}
		}
		rows = append(rows, r)
	}
	return rows
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

var vlansSeenTmpl = template.Must(newTemplate("vlans-seen").Parse(`{{if not .Part}}<!doctype html>
<title>dnshived-web — VLANs seen</title>
` + styleHTML + `
` + navHTML + `
<h1>VLANs seen</h1>
<p><a href="/probes">&larr; back to Probes</a></p>
<p class="dim">What the probe host hears on its trunk, without sending anything: VLAN tags, DHCP servers answering there and the networks the addresses point to. A VLAN without a scope can be turned into one; the wizard opens with the VLAN and the network filled in, and nothing is saved until you finish it.</p>
{{end}}{{if .NoHosts}}<p class="dim">No probe host is configured.</p>{{end}}
{{range .Errs}}<p class="warn" title="The probe host did not answer GET /api/v1/vlans-seen.">{{.}}</p>{{end}}
{{if .Rows}}<table class="list" style="width:100%;table-layout:fixed">
<colgroup><col style="width:6rem"><col style="width:8rem"><col style="width:10rem"><col><col style="width:16rem"><col style="width:8rem"><col style="width:12rem"></colgroup>
<thead><tr><th>VLAN</th><th>Interface</th><th>Network</th><th>DHCP server</th><th>Scope</th><th>Last heard</th><th></th></tr></thead>
<tbody>{{range .Rows}}<tr>
<td>{{.VLAN}}</td><td>{{.Interface}}</td>
<td title="{{range .Subnets}}{{.CIDR}} ({{.Hosts}} hosts, from {{if eq .Source "dhcp"}}a DHCP reply{{else}}ARP/addresses: a /24 guess{{end}}) {{end}}">{{if .Subnet}}{{.Subnet}}{{else}}<span class="dim">unknown</span>{{end}}</td>
<td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{range .Servers}}{{.IP}}{{if .Ours}} is this cluster (scope {{.Ours}}){{end}}{{if .Router}} router {{.Router}}{{end}}; {{end}}">{{range .Servers}}{{if .Ours}}<a href="/scopes/{{.Ours}}" title="Served by this cluster: scope {{.Ours}}">{{.IP}}</a>{{else}}{{.IP}}{{end}} {{else}}<span class="dim">none heard</span>{{end}}</td>
<td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{.Used}}">{{if .Used}}{{.Used}}{{else}}<span class="dim">no scope yet</span>{{end}}</td>
<td style="white-space:nowrap">{{.LastAge}}</td>
<td>{{if .Probe}}<form method="post" action="/probes/vlans/scope"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="interface" value="{{.Interface}}"><input type="hidden" name="vlan" value="{{.VLAN}}"><button type="submit" class="btn-primary" title="Sends one DHCPDISCOVER on this VLAN and fills a new scope in from the answer. No lease is taken.">Probe and create…</button></form>{{else if .AddURL}}<a class="lbtn primary" href="{{.AddURL}}">Add a scope…</a>{{end}}</td>
</tr>{{end}}</tbody></table>
{{else if not .NoHosts}}<p class="dim">Nothing heard yet. The probe host listens on the trunk interfaces it is configured with; give it a few minutes of traffic.</p>{{end}}
`))

func handleVLANsSeen(ref *configRef) http.HandlerFunc {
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
		renderTemplate(w, vlansSeenTmpl, data, "vlans-seen")
	}
}
