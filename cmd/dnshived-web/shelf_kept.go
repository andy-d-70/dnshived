// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/devices"
)

// fetchShelfKept asks the cores in order for what was changed, removed or refused on the shelf.
func fetchShelfKept(nodes []NodeConfig) ([]devices.Kept, error) {
	last := fmt.Errorf("no core is configured")
	for _, n := range nodes {
		req, err := http.NewRequest(http.MethodGet, n.baseURL()+"/api/v1/shelf/kept", nil)
		if err != nil {
			return nil, err
		}
		if n.AdminToken != "" {
			req.Header.Set("Authorization", "Bearer "+n.AdminToken)
		}
		resp, err := bigDocHTTPClient.Do(req)
		if err != nil {
			last = fmt.Errorf("%s: %w", n.Name, err)
			continue
		}
		var out []devices.Kept
		if resp.StatusCode == http.StatusOK {
			err = json.NewDecoder(http.MaxBytesReader(nil, resp.Body, maxShelfAnswer)).Decode(&out)
		} else {
			err = fmt.Errorf("answered %s", resp.Status)
		}
		_ = resp.Body.Close()
		if err == nil {
			return out, nil
		}
		last = fmt.Errorf("%s: %w", n.Name, err)
	}
	return nil, fmt.Errorf("read the removed entries: %w", last)
}

// keptReservation is the entry a kept row held; false when it holds none that can be read.
func keptReservation(k devices.Kept) (config.Reservation, bool) {
	var d devices.Device
	if err := json.Unmarshal(k.Body, &d); err != nil || d.Reservation.MAC == "" && d.Reservation.ClientID == "" {
		return config.Reservation{}, false
	}
	return d.Reservation, true
}

type shelfKeptRow struct {
	ID, When, Reason, By string
	Res                  config.Reservation
}

type shelfKeptData struct {
	Bulk *bulkResult
	Rows []shelfKeptRow
}

func shelfKeptRows(kept []devices.Kept) []shelfKeptRow {
	var out []shelfKeptRow
	for _, k := range kept {
		if res, ok := keptReservation(k); ok {
			out = append(out, shelfKeptRow{ID: k.ID, When: time.UnixMilli(k.TimeMs).Format("2006-01-02 15:04"),
				Reason: k.Reason, By: k.Author, Res: res})
		}
	}
	return out
}

var shelfKeptTmpl = template.Must(newTemplate("shelf-kept").Parse(`<!doctype html>
<title>dnshived-web — removed from the shelf</title>
` + styleHTML + navHTML + `
<style>.kept-restore{width:auto;min-height:0;padding:.3rem .65rem;border:1px solid var(--border);border-radius:7px;background:var(--panel);color:var(--text);font:inherit;font-weight:600;cursor:pointer}</style>
<div class="pagehead"><h1>Removed entries</h1></div>
<p><a href="/shelf">&larr; Reservation shelf</a></p>
{{with .Bulk}}<div class="card" role="status"><b>{{.Done}}</b>{{if .Skipped}}<details open><summary>{{len .Skipped}} noted</summary><ul>{{range .Skipped}}<li>{{.}}</li>{{end}}</ul></details>{{end}}</div>{{end}}
<section class="card pend-card">
<p class="dim">What was deleted, replaced, left out or refused. Kept for 90 days, newest first. Restore puts the entry on the shelf; it never replaces one that is there.</p>
{{if .Rows}}<div class="table-wrap"><table class="list-table" border="1" cellpadding="4" cellspacing="0">
<thead><tr><th>When</th><th>Why</th><th>By</th><th>IP</th><th>MAC</th><th>Hostname</th><th></th></tr></thead>
<tbody data-list="kept" data-pager="10,25,50,100,all" data-pager-key="kept">
{{range .Rows}}<tr><td>{{.When}}</td><td>{{.Reason}}</td><td>{{.By}}</td><td class="mono">{{.Res.IP}}</td><td class="mono">{{.Res.MAC}}</td><td title="{{.Res.Hostname}}">{{or .Res.Hostname "—"}}</td>
<td><form method="post" action="/shelf/restore" style="margin:0"><input type="hidden" name="id" value="{{.ID}}"><button class="kept-restore" type="submit">Restore</button></form></td></tr>
{{end}}</tbody></table></div>{{else}}<p class="ok">Nothing was removed in the last 90 days.</p>{{end}}
</section>
` + clientListHTML))

func handleShelfKeptPage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kept, err := fetchShelfKept(nodesIncludingSelf(ref.Load()))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		data := shelfKeptData{Rows: shelfKeptRows(kept)}
		if id := r.URL.Query().Get("bulk"); id != "" {
			user, _ := userFromContext(r)
			if res, ok := bulkResults.get(id, user.Name); ok {
				data.Bulk = &res
			}
		}
		renderTemplate(w, shelfKeptTmpl, data, "shelf")
	}
}

// handleShelfRestore (POST /shelf/restore) puts one kept entry back on the shelf.
func handleShelfRestore(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		nodes := nodesIncludingSelf(ref.Load())
		kept, err := fetchShelfKept(nodes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		id := r.PostForm.Get("id")
		i := slices.IndexFunc(kept, func(k devices.Kept) bool { return k.ID == id })
		var res config.Reservation
		ok := i >= 0
		if ok {
			res, ok = keptReservation(kept[i])
		}
		if !ok {
			http.Error(w, "that entry is no longer kept", http.StatusConflict)
			return
		}
		n, left, node, err := postShelfImport(nodes, userName(r), []shelfImportItem{{Res: res}})
		if err != nil {
			http.Error(w, "nothing was restored: "+err.Error(), http.StatusBadGateway)
			return
		}
		if n > 0 {
			pushAudit(node, userName(r), "shelf.restore", "put "+res.MAC+" back on the shelf")
		}
		done, err := bulkResults.put(bulkResult{user: userName(r), Done: fmt.Sprintf("%d entry(ies) restored", n), Skipped: left})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/shelf/kept?bulk="+done, http.StatusSeeOther)
	}
}

func userName(r *http.Request) string {
	user, _ := userFromContext(r)
	return user.Name
}
