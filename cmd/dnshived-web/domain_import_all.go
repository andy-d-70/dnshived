// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"html/template"
	"io"
	"maps"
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
	Notes     []string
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
	best := allImportMatches(known, name)
	if best == "" {
		best = derivedDomain(name)
	}
	if lname == best {
		return best, "@", true
	}
	trimmed := strings.TrimSuffix(name, ".")
	cut := len(trimmed) - len(best) - 1
	if cut <= 0 || !strings.EqualFold(trimmed[cut+1:], best) {
		return "", "", false
	}
	return best, trimmed[:cut], true
}

type allImportLine struct {
	trim string
	note string
	f    []string
	// domain is set when the line has a column of its own for it: the domain is then exactly that, whatever dots the
	// host holds.
	domain string
}

// derivedDomain is the domain a name below no known domain would create.
func derivedDomain(name string) string {
	lname := strings.ToLower(strings.TrimSuffix(name, "."))
	labels := strings.Split(lname, ".")
	if len(labels) >= 3 {
		return strings.Join(labels[1:], ".")
	}
	return lname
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
	skip := func(raw, note string) {
		plan.Skipped = append(plan.Skipped, importRow{Raw: raw, Status: "skipped", Note: note})
	}
	var parsed []allImportLine
	input, cut := importLines(text)
	if cut {
		skip("", fmt.Sprintf("only the first %d lines are read", importMaxLines))
	}
	for _, line := range input {
		raw := line.text
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, ";") || strings.HasPrefix(trim, "#") {
			continue
		}
		if line.bad != "" {
			skip(trim, line.bad)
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
		if host, domain, rest, ok := explicitHostDomain(f); ok {
			if !config.ValidDomainName(domain) {
				skip(trim, fmt.Sprintf("%q is not a usable domain name", domain))
				continue
			}
			parsed = append(parsed, allImportLine{trim: trim, f: append([]string{host}, rest...), domain: domain})
			continue
		}
		if len(f) < 2 {
			skip(trim, "no record found in this line")
			continue
		}
		if !isASCII(f[0]) {
			skip(trim, "use the punycode form (xn--…) for a name with other characters than ASCII")
			continue
		}
		parsed = append(parsed, allImportLine{trim: trim, note: line.note, f: f})
	}
	// Names below no known domain create one. The shortest of the candidates wins wherever the lines are, so
	// hostname.x.foo.bar and a.foo.bar both go into foo.bar, never into two domains depending on their order.
	var derived []string
	for _, l := range parsed {
		if l.domain != "" {
			if !slices.Contains(known, l.domain) {
				known = append(known, l.domain)
			}
		}
	}
	for _, l := range parsed {
		if l.domain != "" {
			continue
		}
		if _, _, ok := allImportDomain(known, l.f[0], def); ok && allImportMatches(known, l.f[0]) == "" && strings.Contains(l.f[0], ".") {
			if d := derivedDomain(l.f[0]); !slices.Contains(derived, d) {
				derived = append(derived, d)
			}
		}
	}
	for _, d := range derived {
		minimal := true
		for _, o := range derived {
			if o != d && strings.HasSuffix(d, "."+o) {
				minimal = false
			}
		}
		if minimal && !slices.Contains(known, d) {
			known = append(known, d)
		}
	}
	lines := map[string][]string{}
	notes := map[string][]string{}
	var order []string
	for _, l := range parsed {
		domain, host, ok := l.domain, l.f[0], true
		if l.domain == "" {
			domain, host, ok = allImportDomain(known, l.f[0], def)
		}
		switch {
		case !ok:
			skip(l.trim, "the name has no domain: choose a default domain")
			continue
		case !config.ValidDomainName(domain):
			skip(l.trim, fmt.Sprintf("%q is not a usable domain name", domain))
			continue
		}
		if _, seen := lines[domain]; !seen {
			order = append(order, domain)
		}
		if l.note != "" && !slices.Contains(notes[domain], l.note) {
			notes[domain] = append(notes[domain], l.note)
		}
		lines[domain] = append(lines[domain], withOwner(host, l.f[1:]))
	}
	for _, domain := range order {
		d, had := existing[domain]
		g := &allImportGroup{Domain: domain, NewDomain: !had, Linked: d.ForkedFrom, Notes: notes[domain]}
		if g.Linked != "" {
			for _, l := range lines[domain] {
				g.Rows = append(g.Rows, importRow{Raw: l, Status: "skipped", Note: "this domain is linked to " + g.Linked + "; import into the original"})
			}
		} else {
			g.Rows = parseImport(domain, d.Records, strings.Join(lines[domain], "\n"))
		}
		plan.Groups = append(plan.Groups, g)
	}
	checkAllImport(&plan, domains)
	return plan
}

// checkAllImport is the check before anything is staged. A new domain below another domain is noted, since its names
// are then answered from that separate domain; a name that would exist in two domains at once is a conflict.
func checkAllImport(plan *allImportPlan, domains []config.LocalDomain) {
	fqdn := func(host, domain string) string {
		if host == "@" || host == "" {
			return strings.ToLower(domain)
		}
		return strings.ToLower(host + "." + domain)
	}
	owner := map[string]string{}
	all := map[string]bool{}
	for _, d := range domains {
		all[strings.ToLower(d.Name)] = true
		for _, r := range d.Records {
			owner[fqdn(domHostLabel(r.Host), d.Name)+"|"+strings.ToUpper(r.Type)] = d.Name
		}
	}
	for _, g := range plan.Groups {
		all[g.Domain] = true
	}
	for _, g := range plan.Groups {
		if g.NewDomain {
			for _, parent := range slices.Sorted(maps.Keys(all)) {
				if parent != g.Domain && strings.HasSuffix(g.Domain, "."+parent) {
					g.Notes = append(g.Notes, fmt.Sprintf("%s lies below %s: its names are answered from this separate domain, not from %s", g.Domain, parent, parent))
					break
				}
			}
		}
		for i := range g.Rows {
			row := &g.Rows[i]
			if row.Status != "new" {
				continue
			}
			parts := strings.SplitN(row.Line, "|", 3)
			if len(parts) < 3 {
				continue
			}
			key := fqdn(parts[1], g.Domain) + "|" + strings.ToUpper(parts[0])
			if other, ok := owner[key]; ok && !strings.EqualFold(other, g.Domain) {
				row.Status, row.Note = "conflict", "the same name and type is also in "+other
				continue
			}
			owner[key] = g.Domain
		}
		for _, row := range g.Rows {
			if row.Status == "new" {
				g.New++
			}
		}
	}
}

// withOwner builds a zone line that names its owner and class, so a host called a or mx is not taken for a record type.
func withOwner(host string, rest []string) string {
	out := []string{host}
	if len(rest) > 0 && isZoneTTL(rest[0]) {
		out = append(out, rest[0])
		rest = rest[1:]
	}
	if len(rest) > 0 && strings.EqualFold(rest[0], "IN") {
		rest = rest[1:]
	}
	return strings.Join(append(append(out, "IN"), rest...), " ")
}

// allImportMatches is the longest known domain the name lies in, or "".
func allImportMatches(known []string, name string) string {
	lname := strings.ToLower(strings.TrimSuffix(name, "."))
	best := ""
	for _, d := range known {
		if (lname == d || strings.HasSuffix(lname, "."+d)) && len(d) > len(best) {
			best = d
		}
	}
	return best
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
` + dnsTabs("/config/domains/import") + `
{{if .Plan}}
<p class="dim">Nothing is staged yet. {{.New}} new record(s) in {{len .Plan.Groups}} domain(s), {{.NewDoms}} of them new domains. Duplicates, conflicts and skipped lines are left out.</p>
<form method="post" action="/config/domains/import/stage">
{{range .Plan.Groups}}{{$g := .Domain}}<h3>{{.Domain}} {{if .NewDomain}}<span class="chip warn" title="this domain does not exist yet and is created with the import">new domain</span> <label class="dim" style="font-weight:400"><input type="checkbox" name="create" value="{{.Domain}}" checked> create this domain (untick to leave its lines out)</label>{{end}}</h3>
{{range .Notes}}<p class="dim" title="Both ways of writing a subdomain exist: in the host column or in the domain column. The domain column is taken as written.">&#9432; {{.}}</p>{{end}}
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
		create := map[string]bool{}
		for _, v := range r.PostForm["create"] {
			create[strings.ToLower(strings.TrimSpace(v))] = true
		}
		for i, name := range ds {
			name = strings.ToLower(strings.TrimSpace(name))
			h, err := parseDomainHostLine(strings.TrimSpace(ls[i]))
			if err != nil {
				http.Error(w, "line "+fmt.Sprint(i+1)+": "+err.Error(), http.StatusBadRequest)
				return
			}
			idx, ok := index[name]
			if !ok {
				if !create[name] {
					continue
				}
				if !config.ValidDomainName(name) {
					http.Error(w, fmt.Sprintf("%q is not a usable domain name", name), http.StatusBadRequest)
					return
				}
				domains = append(domains, config.LocalDomain{Name: name})
				idx = len(domains) - 1
				index[name] = idx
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

// explicitHostDomain reads "host domain address" (the domain in a column of its own, anything after the address is a
// description). The host may hold dots: in Unbound a subdomain is part of either column, and the domain column is
// taken as it is written.
func explicitHostDomain(f []string) (host, domain string, rest []string, ok bool) {
	if len(f) < 3 || !strings.Contains(f[1], ".") || isImportType(f[1]) || isZoneTTL(f[1]) || strings.EqualFold(f[1], "IN") {
		return "", "", nil, false
	}
	t, isAddr := addrType(f[2])
	if !isAddr {
		return "", "", nil, false
	}
	return f[0], strings.ToLower(strings.TrimSuffix(f[1], ".")), []string{t, f[2]}, true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
