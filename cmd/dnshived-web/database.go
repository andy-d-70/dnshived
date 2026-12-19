// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"html/template"
	"net/http"
	"strconv"
	"sync"
)

type dbCoreState struct {
	State   string `json:"state"`
	Reason  string `json:"reason"`
	Changed string `json:"changed"`
	Rows    int    `json:"rows"`
	Leader  string `json:"leader"`
	Error   string `json:"error"`
}

type dbCoreRow struct {
	Name  string
	Class string
	Text  string
	dbCoreState
}

type dbPage struct {
	Class, Head, Detail string
	Cores               []dbCoreRow
}

func fetchDatabaseStates(nodes []NodeConfig) []dbCoreRow {
	out := make([]dbCoreRow, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i].Name = n.displayName()
			code, err := doGet(httpClient, n, "/api/v1/datadb", &out[i].dbCoreState)
			switch {
			case code == http.StatusNotFound:
				out[i].Error = "no configuration database running (journal off or an older version)"
			case err != nil:
				out[i].Error = err.Error()
			case code != http.StatusOK:
				out[i].Error = "HTTP " + strconv.Itoa(code)
			}
		}()
	}
	wg.Wait()
	return out
}

// databaseVerdict marks every core and sums them up. Only "every core answers, uses the database and holds the same
// number of rows" counts as finished and verified; the move itself compares each core's files before it switches.
func databaseVerdict(cores []dbCoreRow) dbPage {
	var using, copying, failed int
	rows := map[int]bool{}
	for i := range cores {
		c := &cores[i]
		switch {
		case c.Error != "":
			c.Class, c.Text = "crit", "unknown"
			failed++
		case c.State == "database":
			c.Class, c.Text = "ok", "database"
			using++
			rows[c.Rows] = true
		case c.State == "copied":
			c.Class, c.Text = "warn", "copied, being checked"
			copying++
		default:
			c.Class, c.Text = "warn", "files"
		}
	}
	p := dbPage{Cores: cores}
	switch {
	case len(cores) == 0:
		p.Class, p.Head = "warn", "No core to ask."
	case using == len(cores) && len(rows) == 1:
		p.Class, p.Head = "ok", "Finished and verified: every core uses the database."
	case using == len(cores):
		p.Class, p.Head, p.Detail = "warn", "Finished, not verified: the cores hold different numbers of rows.", "A core that was away catches up by itself. Look again in a minute; if it stays, see that core's log."
	case copying > 0:
		p.Class, p.Head, p.Detail = "warn", "The move is running.", "DNS and DHCP keep running; configuration changes wait."
	case using > 0:
		p.Class, p.Head, p.Detail = "warn", "Not verified: not every core confirms the database.", "See the reason on the core's line."
	case failed == len(cores):
		p.Class, p.Head, p.Detail = "crit", "No core reports a configuration database.", "See the reason on each line."
	default:
		p.Class, p.Head, p.Detail = "warn", "The configuration is still in files.", "The move starts by itself once every core can and a backup password is set."
	}
	return p
}

var databaseTmpl = template.Must(newTemplate("database").Parse(`<!doctype html>
<title>dnshived-web — database</title>
` + styleHTML + `
` + navHTML + `
<h1>Database</h1>
<p class="dim crumb"><a href="/config">Cluster</a> &rsaquo; Database</p>
<p class="{{.Class}}" role="status"><b>{{.Head}}</b> {{.Detail}}</p>
<div class="table-wrap"><table class="list-table" border="1" cellpadding="4" cellspacing="0" style="width:100%;table-layout:fixed">
<colgroup><col style="width:16%"><col style="width:18%"><col style="width:10%"><col style="width:12%"><col style="width:18%"><col style="width:26%"></colgroup>
<tr><th>Core</th><th>Source of the configuration</th><th>Rows</th><th>Leading core</th><th>State changed (UTC)</th><th>Reason</th></tr>
{{range .Cores}}<tr><td>{{.Name}}</td><td class="{{.Class}}">{{.Text}}</td><td>{{if not .Error}}{{.Rows}}{{end}}</td><td>{{.Leader}}</td><td>{{.Changed}}</td>
<td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{{.Error}}{{.Reason}}">{{.Error}}{{.Reason}}</td></tr>
{{end}}</table></div>
`))

func handleDatabase(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		renderTemplate(w, databaseTmpl, databaseVerdict(fetchDatabaseStates(nodesIncludingSelf(ref.Load()))), "database")
	}
}
