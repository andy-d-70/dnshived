// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
	"slices"
	"strings"

	"dnshived/internal/config"
)

type allImportGroup struct {
	Domain    string
	NewDomain bool
	Linked    string
	Rows      []importRow
	New       int
}

type allImportPlan struct {
	Groups  []*allImportGroup
	Skipped []importRow
}

// allImportDomain picks the domain a name belongs to: the longest existing or already derived domain it lies in, else a
// new one (the name without its first label, or the name itself when it has two labels). A bare label needs def.
func allImportDomain(known []string, name, def string) (domain, host string, ok bool) {
	lname := strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "@" || !strings.Contains(lname, ".") {
		if def == "" {
			return "", "", false
		}
		if name == "@" {
			return def, "@", true
		}
		return def, name, true
	}
	best := ""
	for _, d := range known {
		if (lname == d || strings.HasSuffix(lname, "."+d)) && len(d) > len(best) {
			best = d
		}
	}
	if best == "" {
		labels := strings.Split(lname, ".")
		best = lname
		if len(labels) >= 3 {
			best = strings.Join(labels[1:], ".")
		}
	}
	if lname == best {
		return best, "@", true
	}
	trimmed := strings.TrimSuffix(name, ".")
	return best, trimmed[:len(trimmed)-len(best)-1], true
}

func planAllImport(domains []config.LocalDomain, def, text string) allImportPlan {
	var plan allImportPlan
	existing := map[string]config.LocalDomain{}
	known := make([]string, 0, len(domains))
	for _, d := range domains {
		n := strings.ToLower(d.Name)
		existing[n] = d
		known = append(known, n)
	}
	lines := map[string][]string{}
	var order []string
	skip := func(raw, note string) {
		plan.Skipped = append(plan.Skipped, importRow{Raw: raw, Status: "skipped", Note: note})
	}
	for n, raw := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if n >= importMaxLines {
			skip("", fmt.Sprintf("only the first %d lines are read", importMaxLines))
			break
		}
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, ";") || strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasPrefix(trim, "$") || raw[0] == ' ' || raw[0] == '\t' || importAppLineRe.MatchString(trim) {
			skip(trim, "a zone file or an indented line needs its domain: import it on the domain's own page")
			continue
		}
		f, header := importLineFields(raw, "")
		if header {
			continue
		}
		if f == nil {
			f = splitZoneFields(raw)
		}
		if len(f) < 2 {
			skip(trim, "no record found in this line")
			continue
		}
		domain, host, ok := allImportDomain(known, f[0], def)
		switch {
		case !ok:
			skip(trim, "the name has no domain: choose a default domain")
			continue
		case !config.ValidDomainName(domain):
			skip(trim, fmt.Sprintf("%q is not a usable domain name", domain))
			continue
		}
		if !slices.Contains(known, domain) {
			known = append(known, domain)
		}
		if _, ok := lines[domain]; !ok {
			order = append(order, domain)
		}
		lines[domain] = append(lines[domain], host+" "+strings.Join(f[1:], " "))
	}
	for _, domain := range order {
		d, had := existing[domain]
		g := &allImportGroup{Domain: domain, NewDomain: !had, Linked: d.ForkedFrom}
		if g.Linked != "" {
			for _, l := range lines[domain] {
				g.Rows = append(g.Rows, importRow{Raw: l, Status: "skipped", Note: "this domain is linked to " + g.Linked + "; import into the original"})
			}
		} else {
			g.Rows = parseImport(domain, d.Records, strings.Join(lines[domain], "\n"))
		}
		for _, row := range g.Rows {
			if row.Status == "new" {
				g.New++
			}
		}
		plan.Groups = append(plan.Groups, g)
	}
	return plan
}

type allImportPage struct {
	Pending bool
	Domains []string
	Default string
	Text    string
	Error   string
	Plan    *allImportPlan
	New     int
	NewDoms int
}

var allImportTmpl = template.Must(newTemplate("import-all").Parse(`<!doctype html>
<title>dnshived-web — import DNS records</title>
` + styleHTML + navHTML + pendingBannerHTML + `
<div class="pagehead"><h1>Import DNS records</h1></div>
{{if .Plan}}
<p class="dim">Nothing is staged yet. {{.New}} new record(s) in {{len .Plan.Groups}} domain(s), {{.NewDoms}} of them new domains. Duplicates, conflicts and skipped lines are left out.</p>
<form method="post" action="/config/domains/import/stage">
{{range .Plan.Groups}}{{$g := .Domain}}<h3>{{.Domain}} {{if .NewDomain}}<span class="chip warn" title="this domain does not exist yet and is created with the import">new domain</span>{{end}}</h3>
<div class="table-wrap"><table class="list-table" border="1" cellpadding="4">
<colgroup><col style="width:8rem"><col><col style="width:40%"></colgroup>
<tr><th>Result</th><th>Record</th><th>Note</th></tr>
{{range .Rows}}<tr><td><span class="chip {{if eq .Status "new"}}ok{{else if eq .Status "conflict"}}crit{{else}}warn{{end}}">{{.Status}}</span>{{if eq .Status "new"}}<input type="hidden" name="d" value="{{$g}}"><input type="hidden" name="l" value="{{.Line}}">{{end}}</td><td class="mono">{{if .Line}}{{.Line}}{{else}}{{.Raw}}{{end}}</td><td class="dim">{{.Note}}</td></tr>{{end}}
</table></div>{{end}}
{{if .Plan.Skipped}}<h3>Skipped lines</h3><div class="table-wrap"><table class="list-table" border="1" cellpadding="4"><colgroup><col><col style="width:50%"></colgroup>
{{range .Plan.Skipped}}<tr><td class="mono">{{.Raw}}</td><td class="dim">{{.Note}}</td></tr>{{end}}</table></div>{{end}}
<p class="form-actions"><a href="/config/domains/import" class="btn-cancel">Back</a>{{if .New}}<button type="submit" class="btn-success">Stage {{.New}} new record(s)</button>{{end}}</p>
</form>
{{else}}
<section class="card pend-card">
{{with .Error}}<p class="crit">{{.}}</p>{{end}}
<form method="post" action="/config/domains/import" enctype="multipart/form-data">
<p class="dim">One list for any number of domains. Each line names its domain: <span class="mono">host.example.lan 10.0.0.5</span>, <span class="mono">10.0.0.5 host.example.lan</span>, CSV rows (name,ttl,type,data) or zone-file lines with a full name. A name below a domain that exists goes into it; a name below a domain that does not exist yet creates that domain (the name without its first label, or the name itself when it has two labels). Nothing is changed by this step.</p>
<p><label>Domain for names without one <select name="default" class="js-combo" aria-label="Default domain"><option value="">none</option>{{range .Domains}}<option value="{{.}}"{{if eq . $.Default}} selected{{end}}>{{.}}</option>{{end}}</select></label></p>
<p><label>Paste lines<br><textarea name="text" rows="14" cols="110" class="mono" spellcheck="false">{{.Text}}</textarea></label></p>
<p><label>or choose a file <input type="file" name="file" accept=".csv,.txt,.hosts,text/csv,text/plain"></label></p>
<p class="form-actions"><a href="/config/domains" class="btn-cancel">Cancel</a><button type="submit" class="btn-primary">Check the lines</button></p>
</form>
</section>
{{end}}
`))

func allImportRead(w http.ResponseWriter, r *http.Request) (text string, err error) {
	r.Body = http.MaxBytesReader(w, r.Body, importMaxBytes+1<<20)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		if err = r.ParseMultipartForm(importMaxBytes + 1<<20); err != nil {
			return "", err
		}
		defer func() { _ = r.MultipartForm.RemoveAll() }()
		if f, _, ferr := r.FormFile("file"); ferr == nil {
			defer func() { _ = f.Close() }()
			b, rerr := io.ReadAll(io.LimitReader(f, importMaxBytes+1))
			if rerr != nil {
				return "", rerr
			}
			if len(b) > importMaxBytes {
				return "", fmt.Errorf("the file is larger than %d KiB", importMaxBytes>>10)
			}
			return string(b), nil
		}
	} else if err = r.ParseForm(); err != nil {
		return "", err
	}
	return r.FormValue("text"), nil
}

func domainNames(domains []config.LocalDomain) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		out = append(out, d.Name)
	}
	slices.Sort(out)
	return out
}

// handleDomainImportAllForm (GET /config/domains/import) shows the cross-domain import form.
func handleDomainImportAllForm(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, _, pending, err := currentEditableConfig(nodesIncludingSelf(ref.Load()))
		if err != nil {
			http.Error(w, "could not read the configuration from any node: "+err.Error(), http.StatusBadGateway)
			return
		}
		renderTemplate(w, allImportTmpl, allImportPage{Pending: pending, Domains: domainNames(c.LocalDomains)}, "domain import")
	}
}

// handleDomainImportAllPreview (POST /config/domains/import) plans the import and shows it. It changes nothing.
func handleDomainImportAllPreview(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		text, err := allImportRead(w, r)
		if err != nil {
			http.Error(w, "bad form or too large: "+err.Error(), http.StatusBadRequest)
			return
		}
		c, _, pending, err := currentEditableConfig(nodesIncludingSelf(ref.Load()))
		if err != nil {
			http.Error(w, "could not read the configuration from any node: "+err.Error(), http.StatusBadGateway)
			return
		}
		page := allImportPage{Pending: pending, Domains: domainNames(c.LocalDomains), Default: strings.ToLower(strings.TrimSpace(r.FormValue("default"))), Text: text}
		if page.Default != "" && !slices.Contains(page.Domains, page.Default) {
			page.Default = ""
		}
		plan := planAllImport(c.LocalDomains, page.Default, text)
		if len(plan.Groups) == 0 && len(plan.Skipped) == 0 {
			page.Error = "No records found in the text."
			renderTemplate(w, allImportTmpl, page, "domain import")
			return
		}
		page.Plan = &plan
		for _, g := range plan.Groups {
			page.New += g.New
			if g.NewDomain && g.New > 0 {
				page.NewDoms++
			}
		}
		renderTemplate(w, allImportTmpl, page, "domain import")
	}
}

// handleDomainImportAllStage (POST /config/domains/import/stage) stages the new records, creating the domains that do not exist.
func handleDomainImportAllStage(ref *configRef) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, importMaxBytes+1<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form or too large: "+err.Error(), http.StatusBadRequest)
			return
		}
		ds, ls := r.PostForm["d"], r.PostForm["l"]
		if len(ds) == 0 || len(ds) != len(ls) || len(ds) > importMaxLines {
			http.Error(w, "nothing to import", http.StatusBadRequest)
			return
		}
		cfg := ref.Load()
		current, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		domains := make([]config.LocalDomain, len(current.LocalDomains))
		copy(domains, current.LocalDomains)
		index := map[string]int{}
		for i := range domains {
			domains[i].Records = slices.Clone(domains[i].Records)
			index[strings.ToLower(domains[i].Name)] = i
		}
		touched := map[string]bool{}
		var created []string
		for i, name := range ds {
			name = strings.ToLower(strings.TrimSpace(name))
			h, err := parseDomainHostLine(strings.TrimSpace(ls[i]))
			if err != nil {
				http.Error(w, "line "+fmt.Sprint(i+1)+": "+err.Error(), http.StatusBadRequest)
				return
			}
			idx, ok := index[name]
			if !ok {
				if !config.ValidDomainName(name) {
					http.Error(w, fmt.Sprintf("%q is not a usable domain name", name), http.StatusBadRequest)
					return
				}
				domains = append(domains, config.LocalDomain{Name: name})
				idx = len(domains) - 1
				index[name] = idx
				created = append(created, name)
			}
			if domains[idx].ForkedFrom != "" {
				http.Error(w, fmt.Sprintf("domain %q is linked to %s; import into the original", name, domains[idx].ForkedFrom), http.StatusConflict)
				return
			}
			if err := precheckRecord(domains[idx].Records, h, -1); err != nil {
				http.Error(w, fmt.Sprintf("%s: %v (check the lines again, the domain changed)", name, err), http.StatusConflict)
				return
			}
			domains[idx].Records = append(domains[idx].Records, h)
			touched[name] = true
		}
		for name := range touched {
			domains = config.PropagateForkedDomains(domains, domains[index[name]].Name)
		}
		payload := clusterPushPayloadFrom(current)
		payload.Scopes = current.Scopes
		payload.LocalDomains = domains
		user, _ := userFromContext(r)
		pushCandidateAndRenderResult(w, cfg, payload, user, "/config/domains", "back to the domains")
	}
}
