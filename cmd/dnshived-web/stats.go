// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"cmp"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// statsRowsShown bounds the interface table; the filter reaches the rest.
const statsRowsShown = 100

type statsUpstream struct {
	Server   string  `json:"server"`
	Queries  uint64  `json:"queries"`
	Failures uint64  `json:"failures"`
	AvgMS    float64 `json:"avg_ms"`
	Silent   bool    `json:"silent"`
}

type statsDNSVLAN struct {
	Queries        uint64 `json:"queries"`
	RateLimited    uint64 `json:"rate_limited"`
	WaitingLimited uint64 `json:"waiting_limited"`
	Waiting        int64  `json:"waiting"`
}

type statsDNS struct {
	Available     bool                    `json:"available"`
	Queries       uint64                  `json:"queries"`
	LocalAnswered uint64                  `json:"local_answered"`
	Forwarded     uint64                  `json:"forwarded"`
	HitRatePct    float64                 `json:"hit_rate_pct"`
	UpstreamFails uint64                  `json:"upstream_errors"`
	Dropped       uint64                  `json:"dropped"`
	RateLimited   uint64                  `json:"rate_limited"`
	ForwardLimit  uint64                  `json:"forward_limited"`
	IfaceWaiting  uint64                  `json:"vlan_waiting_limited"`
	ACLDenied     uint64                  `json:"acl_denied"`
	Servers       []statsUpstream         `json:"servers"`
	VLANs         map[string]statsDNSVLAN `json:"vlans"`
}

type statsDHCPScope struct {
	Pool      int    `json:"pool"`
	Active    int    `json:"active"`
	Offered   int    `json:"offered"`
	Declined  int    `json:"declined"`
	Discovers uint64 `json:"discovers"`
	Offers    uint64 `json:"offers"`
	Requests  uint64 `json:"requests"`
	Acks      uint64 `json:"acks"`
	Naks      uint64 `json:"naks"`
	Exhausted uint64 `json:"exhausted"`
	Last      string `json:"last_refusal"`
}

type statsRelayCounters struct {
	RequestsSeen, RequestsForwarded, RequestsDropped, RequestsRateLimited, RequestsClientLimit, RepliesForwarded, GateClosedRequests int64
}

// OtherDrops are the drops that are not simply another core's requests.
func (c statsRelayCounters) OtherDrops() int64 {
	return max(c.RequestsDropped-c.GateClosedRequests, 0)
}

type statsDHCP struct {
	OK       bool                `json:"ok"`
	Counters *statsRelayCounters `json:"counters"`
	Server   *struct {
		Received   uint64 `json:"received"`
		Malformed  uint64 `json:"malformed"`
		Replies    uint64 `json:"replies"`
		SendErrors uint64 `json:"send_errors"`
		Overflow   uint64 `json:"overflow"`
	} `json:"server"`
	VLANs map[string]struct {
		RequestsSeen int64            `json:"requests_seen"`
		Drops        map[string]int64 `json:"drops"`
		Server       *statsDHCPScope  `json:"server"`
	} `json:"vlans"`
}

type statsCoreRow struct {
	Node, Class string
	DNS         statsDNS
	DHCP        statsDHCP
}

type statsServerRow struct {
	Node, Class string
	statsUpstream
}

type statsIfaceRow struct {
	Node, Class, Name string
	DNS               statsDNSVLAN
	Seen, Dropped     int64
	Elsewhere         int64  // ignored because another core serves the scope: not a fault
	Why               string // drop reasons with their counts
	Scope             statsDHCPScope
	trouble           uint64
}

type statsPageData struct {
	Cores   []statsCoreRow
	Servers []statsServerRow
	Rows    []statsIfaceRow
	Matched int
	Query   string
}

// ifaceRows joins what both relays counted per interface, those with trouble first.
func ifaceRows(node, class, query string, dns statsDNS, dhcp statsDHCP) []statsIfaceRow {
	rows := map[string]*statsIfaceRow{}
	row := func(name string) *statsIfaceRow {
		r := rows[name]
		if r == nil {
			r = &statsIfaceRow{Node: node, Class: class, Name: name}
			rows[name] = r
		}
		return r
	}
	for name, v := range dns.VLANs {
		r := row(name)
		r.DNS = v
		r.trouble += v.RateLimited + v.WaitingLimited
	}
	for name, v := range dhcp.VLANs {
		if v.RequestsSeen == 0 && (v.Server == nil || v.Server.Discovers+v.Server.Requests == 0) {
			continue
		}
		r := row(name)
		r.Seen = v.RequestsSeen
		var why []string
		for reason, n := range v.Drops {
			switch {
			case reason == "gate_closed":
				r.Elsewhere = n
			case n > 0:
				r.Dropped += n
				why = append(why, reason+" "+strconv.FormatInt(n, 10))
			}
		}
		slices.Sort(why)
		r.Why = strings.Join(why, ", ")
		if v.Server != nil {
			r.Scope = *v.Server
		}
		r.trouble += uint64(max(r.Dropped, 0)) + r.Scope.Naks + r.Scope.Exhausted
	}
	out := make([]statsIfaceRow, 0, len(rows))
	for name, r := range rows {
		if query == "" || strings.Contains(strings.ToLower(name), query) {
			out = append(out, *r)
		}
	}
	return out
}

var statsTmpl = template.Must(template.New("stats").Parse(`<!doctype html>
<title>dnshived-web — statistics</title>
` + styleHTML + `
` + navHTML + `
<h1>Logs</h1>
` + logsTabs("/stats") + `
<p class="dim">Counted since each relay started.</p>
<h2>DNS</h2>
<table border="1" cellpadding="4" cellspacing="0" data-stack>
<tr><th>Core</th><th>Queries</th><th>Answered here</th><th>Forwarded</th><th>Cache hits</th><th title="a resolver did not answer or refused">Resolver errors</th><th>Dropped</th><th title="per source, per VLAN and per client waiting at the resolver">Rate limited</th><th title="a VLAN already had its share of queries waiting at the resolver">VLAN waiting limit</th><th>Access list</th></tr>
{{range .Cores}}{{if .DNS.Available}}<tr><td class="{{.Class}}">{{.Node}}</td><td>{{.DNS.Queries}}</td><td>{{.DNS.LocalAnswered}}</td><td>{{.DNS.Forwarded}}</td><td>{{printf "%.1f%%" .DNS.HitRatePct}}</td><td>{{.DNS.UpstreamFails}}</td><td>{{.DNS.Dropped}}</td><td>{{.DNS.RateLimited}} / {{.DNS.ForwardLimit}}</td><td>{{.DNS.IfaceWaiting}}</td><td>{{.DNS.ACLDenied}}</td></tr>
{{end}}{{end}}</table>
{{if .Servers}}<table border="1" cellpadding="4" cellspacing="0" data-stack>
<tr><th>Core</th><th>Resolver</th><th>Queries</th><th>Failed</th><th>Average</th><th>State</th></tr>
{{range .Servers}}<tr><td class="{{.Class}}">{{.Node}}</td><td>{{.Server}}</td><td>{{.Queries}}</td><td>{{.Failures}}</td><td>{{printf "%.1f ms" .AvgMS}}</td><td{{if .Silent}} class="warn" title="it stopped answering and is asked last until it answers again"{{end}}>{{if .Silent}}silent{{else}}ok{{end}}</td></tr>
{{end}}</table>{{end}}
<h2>DHCP</h2>
<table border="1" cellpadding="4" cellspacing="0" data-stack>
<tr><th>Core</th><th>Requests</th><th>Replies</th><th title="ignored because another core serves the scope: every core hears every request">Served elsewhere</th><th>Dropped</th><th>Rate limited</th><th title="requests the own DHCP server could not take into its queue">Server overflow</th><th>Malformed</th><th>Send errors</th></tr>
{{range .Cores}}{{if .DHCP.Counters}}<tr><td class="{{.Class}}">{{.Node}}</td><td>{{.DHCP.Counters.RequestsSeen}}</td><td>{{.DHCP.Counters.RepliesForwarded}}</td><td>{{.DHCP.Counters.GateClosedRequests}}</td><td>{{.DHCP.Counters.OtherDrops}}</td><td>{{.DHCP.Counters.RequestsRateLimited}} / {{.DHCP.Counters.RequestsClientLimit}}</td>{{with .DHCP.Server}}<td>{{.Overflow}}</td><td>{{.Malformed}}</td><td>{{.SendErrors}}</td>{{else}}<td>—</td><td>—</td><td>—</td>{{end}}</tr>
{{end}}{{end}}</table>
<h2>Per VLAN</h2>
<form method="get" action="/stats"><input type="search" name="q" value="{{.Query}}" placeholder="interface name"> <button type="submit">Filter</button></form>
<p class="dim">{{len .Rows}} of {{.Matched}} shown, those with drops or refusals first.</p>
<table border="1" cellpadding="4" cellspacing="0" data-stack>
<tr><th>Core</th><th>Interface</th><th>DNS queries</th><th title="rate limited / over the share of waiting queries">DNS limited</th><th>DHCP requests</th><th title="ignored because another core serves the scope">Served elsewhere</th><th>Dropped</th><th title="active leases, open offers and declined addresses of the pool">Pool use</th><th>Offers / ACKs</th><th>NAKs</th><th title="requests that found no free address">Pool empty</th></tr>
{{range .Rows}}<tr><td class="{{.Class}}">{{.Node}}</td><td>{{.Name}}</td><td>{{.DNS.Queries}}</td><td>{{.DNS.RateLimited}} / {{.DNS.WaitingLimited}}</td><td>{{.Seen}}</td><td>{{.Elsewhere}}</td><td{{if .Why}} title="{{.Why}}"{{end}}>{{.Dropped}}</td><td>{{if .Scope.Pool}}<span title="{{.Scope.Active}} active, {{.Scope.Offered}} offered, {{.Scope.Declined}} declined">{{.Scope.Active}} / {{.Scope.Pool}}</span>{{else}}—{{end}}</td><td>{{.Scope.Offers}} / {{.Scope.Acks}}</td><td{{if .Scope.Last}} title="latest refusal: {{.Scope.Last}}"{{end}}>{{.Scope.Naks}}</td><td>{{.Scope.Exhausted}}</td></tr>
{{end}}</table>
{{if not .Rows}}<p class="dim">(no traffic counted)</p>{{end}}
`))

func fetchDNSStats(node NodeConfig) (statsDNS, error) {
	var s statsDNS
	_, err := doGet(httpClient, node, "/api/v1/dnsrelay-stats", &s)
	return s, err
}

func fetchDHCPStats(node NodeConfig) (statsDHCP, error) {
	var s statsDHCP
	_, err := doGet(httpClient, node, "/api/v1/dhcp-stats", &s)
	return s, err
}

func handleStats(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes := nodesIncludingSelf(ref.Load())
		var dns []nodeResult[statsDNS]
		done := make(chan struct{})
		go func() {
			defer close(done)
			dns = fetchAllNodes(nodes, fetchDNSStats)
		}()
		dhcp := fetchAllNodes(nodes, fetchDHCPStats)
		<-done

		data := statsPageData{Query: strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))}
		for i, n := range nodes {
			class := roleClass(n.Name)
			core := statsCoreRow{Node: n.Name, Class: class}
			if dns[i].Err == nil {
				core.DNS = dns[i].Value
			}
			if dhcp[i].Err == nil {
				core.DHCP = dhcp[i].Value
			}
			data.Cores = append(data.Cores, core)
			for _, s := range core.DNS.Servers {
				data.Servers = append(data.Servers, statsServerRow{n.Name, class, s})
			}
			data.Rows = append(data.Rows, ifaceRows(n.Name, class, data.Query, core.DNS, core.DHCP)...)
		}
		slices.SortFunc(data.Rows, func(a, b statsIfaceRow) int {
			return cmp.Or(cmp.Compare(b.trouble, a.trouble), strings.Compare(a.Name, b.Name), strings.Compare(a.Node, b.Node))
		})
		data.Matched = len(data.Rows)
		data.Rows = data.Rows[:min(len(data.Rows), statsRowsShown)]
		renderTemplate(w, statsTmpl, data, "stats")
	}
}
