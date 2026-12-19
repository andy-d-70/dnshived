// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	_ "embed"
	"encoding/csv"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnshived/internal/config"
)

//go:embed vendors.tsv
var vendorsTSV string

var vendorTable = sync.OnceValue(func() map[string]string {
	m := make(map[string]string, 48000)
	for line := range strings.Lines(vendorsTSV) {
		if prefix, name, ok := strings.Cut(strings.TrimRight(line, "\n"), "\t"); ok {
			m[prefix] = name
		}
	}
	return m
})

const (
	vendorPrivate = "Private (randomized) address"
	vendorUnknown = "Unknown prefix"
)

// vendorOf names the registered owner of mac and the matched prefix. IEEE hands out blocks of 24, 28 and 36
// bits, so the longest match wins.
func vendorOf(mac string) (name, prefix string) {
	hex := strings.ToUpper(strings.NewReplacer(":", "", "-", "").Replace(strings.TrimSpace(mac)))
	if len(hex) != 12 {
		return vendorUnknown, ""
	}
	if privateMAC(mac) {
		return vendorPrivate, ""
	}
	for _, n := range [3]int{9, 7, 6} {
		if v, ok := vendorTable()[hex[:n]]; ok {
			return v, hex[:n]
		}
	}
	return vendorUnknown, hex[:6]
}

type vendorScope struct {
	Scope   string
	Devices int
}

type vendorRow struct {
	Vendor   string
	Devices  int
	Scopes   []vendorScope
	Prefixes []string
}

// groupVendors counts the devices seen on each scope per vendor. A reservation that was never seen does not count.
func groupVendors(hosts []hostRow) []vendorRow {
	type acc struct {
		scopes   map[string]map[string]bool
		macs     map[string]bool
		prefixes map[string]bool
	}
	by := map[string]*acc{}
	for _, h := range hosts {
		if !h.Seen || h.MAC == "" {
			continue
		}
		name, prefix := vendorOf(h.MAC)
		a := by[name]
		if a == nil {
			a = &acc{scopes: map[string]map[string]bool{}, macs: map[string]bool{}, prefixes: map[string]bool{}}
			by[name] = a
		}
		if a.scopes[h.Scope] == nil {
			a.scopes[h.Scope] = map[string]bool{}
		}
		mac := strings.ToLower(h.MAC)
		a.scopes[h.Scope][mac], a.macs[mac] = true, true
		if prefix != "" {
			a.prefixes[prefix] = true
		}
	}
	out := make([]vendorRow, 0, len(by))
	for name, a := range by {
		row := vendorRow{Vendor: name, Devices: len(a.macs)}
		for scope, macs := range a.scopes {
			row.Scopes = append(row.Scopes, vendorScope{Scope: scope, Devices: len(macs)})
		}
		sort.Slice(row.Scopes, func(i, j int) bool { return row.Scopes[i].Scope < row.Scopes[j].Scope })
		for p := range a.prefixes {
			row.Prefixes = append(row.Prefixes, p)
		}
		slices.Sort(row.Prefixes)
		out = append(out, row)
	}
	return out
}

// filterVendors keeps the vendors whose name, scope or prefix contains q.
func filterVendors(rows []vendorRow, q string) []vendorRow {
	q = strings.ToLower(q)
	if q == "" {
		return rows
	}
	prefixQ := strings.ToUpper(strings.NewReplacer(":", "", "-", "").Replace(q))
	return slices.DeleteFunc(rows, func(r vendorRow) bool {
		if strings.Contains(strings.ToLower(r.Vendor), q) {
			return false
		}
		for _, s := range r.Scopes {
			if strings.Contains(strings.ToLower(s.Scope), q) {
				return false
			}
		}
		return !slices.ContainsFunc(r.Prefixes, func(p string) bool { return strings.HasPrefix(p, prefixQ) })
	})
}

// sortVendors orders by name or, by default, by the number of devices with the largest first.
func sortVendors(rows []vendorRow, key string, desc bool) {
	sort.Slice(rows, func(i, j int) bool {
		a, b := strings.ToLower(rows[i].Vendor), strings.ToLower(rows[j].Vendor)
		if key != "vendor" && rows[i].Devices != rows[j].Devices {
			return (rows[i].Devices > rows[j].Devices) != desc
		}
		if key == "vendor" && desc {
			return a > b
		}
		return a < b
	})
}

func dhcpTabs(current string) template.HTML {
	return template.HTML(tabLinksHTML([][2]string{{"/hosts", "Hosts"}, {"/hosts/vendors", "Vendors"}, {"/config/dhcp", "Default DHCP options"}, {"/config/dhcp#tab-templates", "Templates"}, {"/optionsets", "Option sets"}, {"/groups", "Scope groups"}, {"/rollout", "Mass rollout"}}, current))
}

// seenHosts is every host of every scope, as the Hosts page collects them, and the scopes' VLAN ids.
func seenHosts(cfg *WebConfig) ([]hostRow, map[string]config.ScopeConfig) {
	nodes := nodesIncludingSelf(cfg)
	rows := fetchAllStatus(cfg, nodes)
	tokens := fetchArbiterTokens(cfg, rows)
	cluster, _, err := firstReachableConfig(nodes)
	cfgScopes := map[string]config.ScopeConfig{}
	if err == nil {
		cfgScopes = cluster.Scopes
	}
	probeOctet := ""
	if len(cfg.ProbeHosts) > 0 {
		probeOctet = nodeAddrLastOctet(cfg.ProbeHosts[0].Addr)
	}
	scopes := buildScopeRows(rows, cfgScopes, tokens, roleByNodeID(rows), iotScopeSet(rows), map[string]bool{})
	return fetchHostRows(scopes, cluster, nodes, probeOctet, time.Now()), cfgScopes
}

// vendorSelection applies the page's and the export's common filters.
func vendorSelection(cfg *WebConfig, q url.Values) (list []vendorRow, scopes []string, cfgScopes map[string]config.ScopeConfig) {
	hosts, cfgScopes := seenHosts(cfg)
	scopes = hostScopeNames(hosts)
	hosts = filterHostScope(hosts, strings.TrimSpace(q.Get("scope")))
	list = filterVendors(groupVendors(hosts), listQuery(q))
	sortVendors(list, q.Get("sort"), q.Get("dir") == "desc")
	return list, scopes, cfgScopes
}

type vendorsPageData struct {
	Tabs         template.HTML
	Rows         []vendorRow
	Scopes       []string
	Scope        string
	Q            string
	ExportURL    string
	Devices      int
	ByNameURL    string
	ByCountURL   string
	FilterHidden []formField
	PagerTop     pagerBar
	PagerBottom  pagerBar
}

func handleVendors(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		list, scopes, _ := vendorSelection(ref.Load(), query)
		per := pagerPer(query)
		keep := pagerKeep(url.Values{}, per)
		for _, k := range []string{"q", "scope", "sort", "dir"} {
			if v := strings.TrimSpace(query.Get(k)); v != "" {
				keep.Set(k, v)
			}
		}
		link := func(sortKey string, desc bool) string {
			v := url.Values{}
			for k, vs := range keep {
				if k != "sort" && k != "dir" {
					v[k] = vs
				}
			}
			v.Set("sort", sortKey)
			if desc {
				v.Set("dir", "desc")
			}
			return "/hosts/vendors?" + v.Encode()
		}
		byName := query.Get("sort") == "vendor"
		desc := query.Get("dir") == "desc"
		devices := 0
		for _, v := range list {
			devices += v.Devices
		}
		size := pagerSize(per, len(list))
		pages := max((len(list)+size-1)/size, 1)
		page, _ := strconv.Atoi(query.Get("page"))
		page = min(max(page, 1), pages)
		start, end := (page-1)*size, min(page*size, len(list))
		top, bottom := newPagerBars("/hosts/vendors", keep, per, len(list), page, pages, start, end)
		top.Show = true
		renderTemplate(w, vendorsTmpl, vendorsPageData{
			Tabs: dhcpTabs("/hosts/vendors"), Rows: list[start:end], Scopes: scopes, Scope: keep.Get("scope"),
			Q: keep.Get("q"), Devices: devices, ExportURL: "/hosts/vendors.csv?" + keep.Encode(),
			ByNameURL: link("vendor", byName && !desc), ByCountURL: link("devices", !byName && !desc),
			FilterHidden: hiddenFields(keep, "per", "sort", "dir"), PagerTop: top, PagerBottom: bottom,
		}, "vendors")
	}
}

// handleVendorsCSV gives one line per vendor and scope, under the page's filters.
func handleVendorsCSV(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, _, cfgScopes := vendorSelection(ref.Load(), r.URL.Query())
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="dnshived-vendors-`+time.Now().Format("2006-01-02")+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"vendor", "scope", "vlan", "devices", "mac_prefixes"})
		for _, v := range list {
			for _, s := range v.Scopes {
				_ = cw.Write([]string{csvSafe(v.Vendor), csvSafe(s.Scope), strconv.Itoa(cfgScopes[s.Scope].VLANID),
					strconv.Itoa(s.Devices), strings.Join(v.Prefixes, " ")})
			}
		}
		cw.Flush()
	}
}

var vendorsTmpl = template.Must(newTemplate("vendors").Parse(`<!doctype html>
<title>dnshived-web — vendors</title>
` + styleHTML + `
` + navHTML + `
<div class="pagehead"><h1>DHCP</h1></div>
{{.Tabs}}
<div class="listbar">
<form method="get" action="/hosts/vendors">{{range .FilterHidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}<input type="search" name="q" value="{{.Q}}" placeholder="Vendor, scope, prefix…" aria-label="Search vendors"><select name="scope" class="js-combo" aria-label="Scope" onchange="this.form.submit()"><option value="">All scopes</option>{{$sc := .Scope}}{{range .Scopes}}<option value="{{.}}"{{if eq . $sc}} selected{{end}}>{{.}}</option>{{end}}</select></form>
<span class="dim" style="font-variant-numeric:tabular-nums">{{.Devices}} device(s) seen</span>
<span class="grow"></span>
<a class="lbtn" href="{{.ExportURL}}" title="The filtered list as a CSV file, one line per vendor and scope">Export CSV</a>
</div>
` + pagerBarDefineHTML + `
{{template "pagerbar" .PagerTop}}
<div class="table-wrap">
<table class="list-table" border="1" cellpadding="4" cellspacing="0" style="min-width:56rem">
<colgroup><col style="width:30%"><col style="width:8%"><col style="width:42%"><col style="width:20%"></colgroup>
<tr><th><a href="{{.ByNameURL}}" style="color:inherit;text-decoration:none">Vendor</a></th><th><a href="{{.ByCountURL}}" style="color:inherit;text-decoration:none">Devices</a></th><th>Seen on</th><th>MAC prefixes</th></tr>
{{range .Rows}}<tr>
  <td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{.Vendor}}">{{.Vendor}}</td>
  <td style="text-align:right;font-variant-numeric:tabular-nums">{{.Devices}}</td>
  <td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{range .Scopes}}{{.Scope}}: {{.Devices}}&#10;{{end}}">{{range $i, $s := .Scopes}}{{if $i}}, {{end}}<a href="/hosts?scope={{$s.Scope}}">{{$s.Scope}}</a> ({{$s.Devices}}){{end}}</td>
  <td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-variant-numeric:tabular-nums" title="{{range .Prefixes}}{{.}} {{end}}">{{range .Prefixes}}{{.}} {{end}}</td>
</tr>
{{else}}<tr><td colspan="4" class="dim">No devices seen.</td></tr>
{{end}}</table>
</div>
{{template "pagerbar" .PagerBottom}}
`))
