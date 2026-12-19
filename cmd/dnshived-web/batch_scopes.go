package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"dnshived/internal/config"
)

type batchInput struct {
	Mode         string
	Source       string
	NamePattern  string
	NameStart    int
	VLANFirst    int
	VLANLast     int
	VLANStep     int
	SubnetFirst  string
	SubnetLast   string
	Parent       string
	WithRes      bool
	DHCPBody     string
	DHCPTemplate Template
	DNSBody      string
	ClientDNS    string
	SelFrom      int
	SelTo        int
	ChangeVLAN   bool
	ChangeSubnet bool
}

type batchRow struct {
	Name     string
	Old      *config.ScopeConfig
	New      config.ScopeConfig
	Errors   []string
	Warnings []string
	Notes    []string
}

func (r batchRow) OK() bool { return len(r.Errors) == 0 }

func batchDigest(rows []batchRow) string {
	h := sha256.New()
	for _, r := range rows {
		fmt.Fprintf(h, "%s|%s|%d|%s|%s|%v\n", r.Name, r.New.Parent, r.New.VLANID, r.New.VIP, r.New.NodeIP, r.New.Reservations)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// batchBuild computes the scopes a batch would produce from the current configuration, with every problem found.
func batchBuild(c config.Cluster, in batchInput) ([]batchRow, error) {
	var rows []batchRow
	var vlans []int
	var nets []netip.Prefix
	var err error
	if in.Mode != "edit" || in.ChangeVLAN {
		if vlans, err = batchVLANRange(in.VLANFirst, in.VLANLast, in.VLANStep); err != nil {
			return nil, err
		}
	}
	if in.Mode != "edit" || in.ChangeSubnet {
		f, e1 := netip.ParsePrefix(strings.TrimSpace(in.SubnetFirst))
		l, e2 := netip.ParsePrefix(strings.TrimSpace(in.SubnetLast))
		if e1 != nil || e2 != nil {
			return nil, fmt.Errorf("first and last subnet must be written like 172.16.25.0/24")
		}
		if nets, err = batchSubnetRange(f, l); err != nil {
			return nil, err
		}
	}
	cand := make(map[string]config.ScopeConfig, len(c.Scopes))
	for k, v := range c.Scopes {
		cand[k] = v
	}
	switch in.Mode {
	case "add", "copy":
		if len(vlans) != len(nets) {
			return nil, fmt.Errorf("%d VLANs but %d subnets: the two ranges must give the same number (set the VLAN step)", len(vlans), len(nets))
		}
		var src config.ScopeConfig
		if in.Mode == "copy" {
			s, ok := c.Scopes[in.Source]
			if !ok {
				return nil, fmt.Errorf("choose the scope to copy")
			}
			src = s
		}
		for i := range vlans {
			name, err := batchExpandPattern(in.NamePattern, in.NameStart, i)
			if err != nil {
				return nil, err
			}
			var sc config.ScopeConfig
			var notes []string
			if in.Mode == "copy" {
				from, ok := batchScopePrefix(src)
				if !ok {
					return nil, fmt.Errorf("the source scope has no usable VIP network")
				}
				sc, notes = batchMoveScope(src, from, nets[i], in.WithRes)
			} else {
				sc = batchNewScope(c, nets[i], in)
			}
			if in.Parent != "" {
				sc.Parent = in.Parent
			}
			sc.VLANID = vlans[i]
			notes = append(notes, applyBatchSets(&sc, in)...)
			row := batchRow{Name: name, New: sc, Notes: notes}
			if _, exists := c.Scopes[name]; exists {
				row.Errors = append(row.Errors, "a scope with this name exists")
			}
			if _, dup := cand[name]; dup && !hasStr(row.Errors, "a scope with this name exists") {
				row.Errors = append(row.Errors, "the name appears twice in this batch")
			}
			cl := c
			cl.Scopes = cand
			if ids := wizardVRRPIDs(cl, strconv.Itoa(sc.VLANID)); len(ids) > 0 {
				sc.VRRPID, _ = strconv.Atoi(ids[0])
			}
			var load []scopeFormRow
			for n, s := range cand {
				load = append(load, scopeFormRow{Name: n, ScopeConfig: s})
			}
			sc.PreferredWorker = lessLoadedWorker(load)
			row.New = sc
			cand[name] = sc
			rows = append(rows, row)
		}
	case "edit":
		var sel []string
		for name, sc := range c.Scopes {
			if sc.VLANID >= in.SelFrom && sc.VLANID <= in.SelTo {
				sel = append(sel, name)
			}
		}
		sort.Slice(sel, func(i, j int) bool {
			a, b := c.Scopes[sel[i]], c.Scopes[sel[j]]
			if a.VLANID != b.VLANID {
				return a.VLANID < b.VLANID
			}
			return sel[i] < sel[j]
		})
		if len(sel) == 0 {
			return nil, fmt.Errorf("no scope has a VLAN between %d and %d", in.SelFrom, in.SelTo)
		}
		if len(sel) > maxBatchScopes {
			return nil, fmt.Errorf("more than %d scopes in one batch", maxBatchScopes)
		}
		if in.ChangeVLAN && len(vlans) != len(sel) {
			return nil, fmt.Errorf("%d scopes selected but %d new VLANs", len(sel), len(vlans))
		}
		if in.ChangeSubnet && len(nets) != len(sel) {
			return nil, fmt.Errorf("%d scopes selected but %d new subnets", len(sel), len(nets))
		}
		for i, name := range sel {
			old := c.Scopes[name]
			oc := old
			sc := old
			var notes []string
			if in.ChangeSubnet {
				from, ok := batchScopePrefix(old)
				if !ok {
					return nil, fmt.Errorf("scope %s has no usable VIP network", name)
				}
				sc, notes = batchMoveScope(old, from, nets[i], in.WithRes)
				if !in.WithRes && len(old.Reservations) > 0 {
					sc.Reservations = old.Reservations
					notes = append(notes, "reservations stay as they are and no longer match the new network")
				}
				sc.Shelved = old.Shelved
				if len(old.Shelved) > 0 {
					notes = append(notes, "shelved reservations are not moved")
				}
			}
			if in.ChangeVLAN {
				sc.VLANID = vlans[i]
			}
			if in.Parent != "" {
				sc.Parent = in.Parent
			}
			notes = append(notes, applyBatchSets(&sc, in)...)
			if sc.VLANID != old.VLANID || sc.Parent != old.Parent || sc.NodeIP != old.NodeIP {
				notes = append(notes, "the scope is rebuilt on commit: its active leases end")
			}
			rows = append(rows, batchRow{Name: name, Old: &oc, New: sc, Notes: notes})
			cand[name] = sc
		}
	default:
		return nil, fmt.Errorf("unknown mode")
	}
	batchCheck(c, cand, rows)
	if in.Mode != "edit" {
		for i := range rows {
			var keep []string
			for _, w := range rows[i].Warnings {
				if !strings.HasPrefix(w, "node_ip is not set") {
					keep = append(keep, w)
				}
			}
			rows[i].Warnings = keep
		}
	}
	return rows, nil
}

func hasStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func applyBatchSets(sc *config.ScopeConfig, in batchInput) (notes []string) {
	if in.DHCPBody != "" {
		body, changes := linkedDHCPBodyFor(in.DHCPBody, in.DHCPTemplate, sc.VIP)
		for _, c := range changes {
			notes = append(notes, "gateway "+c)
		}
		sc.DHCPOptions = splitLines(body)
	}
	if in.ClientDNS != "" {
		sc.ClientDNSServer = in.ClientDNS
	}
	if in.DNSBody != "" {
		if recs, err := parseDNSRecordLines(in.DNSBody); err == nil {
			sc.DNSRecords = recs
		}
	}
	return notes
}

// batchNewScope builds a scope the way the wizard does, from a network and the defaults of the cluster.
func batchNewScope(c config.Cluster, p netip.Prefix, in batchInput) config.ScopeConfig {
	suffix := func(s string, def int) uint64 {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			return uint64(n)
		}
		return uint64(def)
	}
	vipSuf, gwSuf, lo, hi := suffix(scopeVIPSuffix(c), 1), uint64(1), uint64(100), uint64(200)
	if d := c.ScopeDefaults; d != nil {
		gwSuf, lo, hi = suffix(d.GatewaySuffix, 1), suffix(d.DHCPStartSuffix, 100), suffix(d.DHCPEndSuffix, 200)
	}
	base := ip4Base(p)
	at := func(off uint64) string { return batchNum4(base + off).String() }
	return config.ScopeConfig{
		Parent: in.Parent, VIP: fmt.Sprintf("%s/%d", at(vipSuf), p.Bits()),
		Gateway: at(gwSuf), DHCPRange: [2]string{at(lo), at(hi)},
		DHCPOptions: append([]string(nil), c.DefaultDHCPOptions...),
	}
}

func ip4Base(p netip.Prefix) uint64 { return batchIP4Num(p.Masked().Addr()) }

// batchCheck adds the findings that depend on the finished set: names, VLANs, networks, reservations and the
// cluster's own validation.
func batchCheck(c config.Cluster, cand map[string]config.ScopeConfig, rows []batchRow) {
	changed := map[string]bool{}
	for _, r := range rows {
		changed[r.Name] = true
	}
	cl := c
	cl.Scopes = cand
	res := cl.ValidateExtended()
	for i := range rows {
		r := &rows[i]
		sc := cand[r.Name]
		myNet, haveNet := batchScopePrefix(sc)
		for other, o := range cand {
			if other == r.Name {
				continue
			}
			if o.Parent == sc.Parent && o.VLANID == sc.VLANID && sc.VLANID != 0 {
				r.Errors = append(r.Errors, fmt.Sprintf("VLAN %d is already used by scope %s", sc.VLANID, other))
			}
			if on, ok := batchScopePrefix(o); ok && haveNet && on.Overlaps(myNet) {
				r.Errors = append(r.Errors, fmt.Sprintf("the network %s overlaps scope %s (%s)", myNet, other, on))
			}
		}
		r.Errors = append(r.Errors, batchReservationClashes(sc)...)
		for _, e := range filterFindingsForScope(res.Errors, r.Name) {
			r.Errors = append(r.Errors, strings.TrimPrefix(e, fmt.Sprintf("scope %q: ", r.Name)))
		}
		for _, w := range filterFindingsForScope(res.Warnings, r.Name) {
			r.Warnings = append(r.Warnings, strings.TrimPrefix(w, fmt.Sprintf("scope %q: ", r.Name)))
		}
		r.Errors = dedupStrings(r.Errors)
	}
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

type batchPageData struct {
	Mode        string
	In          batchInput
	Scopes      []string
	Workers     []string
	DHCP, DNS   []Template
	ClientDNS   []Template
	DHCPSel     string
	DNSSel      string
	ClientSel   string
	WithRes     bool
	Rows        []batchRow
	Digest      string
	Err         string
	Good, Bad   int
	ShowResults bool
	SubnetFirst string
	SubnetLast  string
}

var batchPageTmpl = template.Must(newTemplate("scopes-batch").Parse(`<!doctype html>
<title>dnshived-web — batch scopes</title>
` + styleHTML + `
` + navHTML + `
<h1>Batch scopes</h1>
` + scopesCrumbHTML("Batch") + `
<div class="tabs" role="tablist"><a class="tab-link" href="/scopes/batch?mode=add" aria-selected="{{if eq .Mode "add"}}true{{else}}false{{end}}">Add many</a><a class="tab-link" href="/scopes/batch?mode=copy" aria-selected="{{if eq .Mode "copy"}}true{{else}}false{{end}}">Copy a scope</a><a class="tab-link" href="/scopes/batch?mode=edit" aria-selected="{{if eq .Mode "edit"}}true{{else}}false{{end}}">Edit many</a></div>
<p class="dim">{{if eq .Mode "add"}}Creates a row of new scopes from a VLAN range and a network range.{{else if eq .Mode "copy"}}Copies one scope to a VLAN range and a network range; every address in it moves to the new network by its host part.{{else}}Changes the VLAN, the network or the sets of every scope in a VLAN range. Everything that depends on the network moves with it. Nothing is applied before you commit the pending change.{{end}}</p>
{{if .Err}}<p class="warn">{{.Err}}</p>{{end}}
<form method="post" action="/scopes/batch">
<input type="hidden" name="mode" value="{{.Mode}}">
<table class="list" style="width:auto">
{{if eq .Mode "copy"}}<tr><td>scope to copy</td><td><select name="source" class="js-combo">{{$s := .In.Source}}{{range .Scopes}}<option {{if eq . $s}}selected{{end}}>{{.}}</option>{{end}}</select></td></tr>{{end}}
{{if eq .Mode "edit"}}<tr><td>scopes with VLAN from / to</td><td><input name="sel_from" size="6" value="{{.In.SelFrom}}"> to <input name="sel_to" size="6" value="{{.In.SelTo}}"></td></tr>
<tr><td>change VLANs</td><td><label><input type="checkbox" name="change_vlan" {{if .In.ChangeVLAN}}checked{{end}}> new VLANs, in the order of the old ones</label></td></tr>{{end}}
{{if or (ne .Mode "edit") .In.ChangeVLAN}}<tr><td>VLAN first / last / step</td><td><input name="vlan_first" size="6" value="{{.In.VLANFirst}}"> <input name="vlan_last" size="6" value="{{.In.VLANLast}}"> <input name="vlan_step" size="3" value="{{.In.VLANStep}}"></td></tr>{{end}}
{{if eq .Mode "edit"}}<tr><td>change networks</td><td><label><input type="checkbox" name="change_subnet" {{if .In.ChangeSubnet}}checked{{end}}> new networks, in the order of the VLANs</label></td></tr>{{end}}
<tr><td>network first / last</td><td><input name="subnet_first" size="18" value="{{.SubnetFirst}}" placeholder="172.16.25.0/24"> <input name="subnet_last" size="18" value="{{.SubnetLast}}" placeholder="172.16.50.0/24"></td></tr>
{{if ne .Mode "edit"}}<tr><td>name pattern<br><small class="dim">the x run counts, for example dante_12xy</small></td><td><input name="name_pattern" value="{{.In.NamePattern}}"> start <input name="name_start" size="6" value="{{.In.NameStart}}"></td></tr>{{end}}
<tr><td>interface</td><td><select name="parent" class="js-combo"><option value="">{{if eq .Mode "add"}}choose{{else}}keep{{end}}</option>{{$p := .In.Parent}}{{range .Workers}}<option {{if eq . $p}}selected{{end}}>{{.}}</option>{{end}}</select></td></tr>
{{if ne .Mode "add"}}<tr><td>reservations</td><td><label><input type="checkbox" name="with_res" {{if .WithRes}}checked{{end}}> move the reservations into the new network (same host part)</label></td></tr>{{end}}
<tr><td>DHCP options set</td><td><select name="dhcp_tpl" class="js-combo"><option value="">{{if eq .Mode "add"}}cluster defaults{{else}}keep{{end}}</option>{{$d := .DHCPSel}}{{range .DHCP}}<option value="{{.ID}}" {{if eq .ID $d}}selected{{end}}>{{.Name}}</option>{{end}}</select></td></tr>
<tr><td>client DNS set</td><td><select name="cdns_tpl" class="js-combo"><option value="">keep</option>{{$d := .ClientSel}}{{range .ClientDNS}}<option value="{{.ID}}" {{if eq .ID $d}}selected{{end}}>{{.Name}}</option>{{end}}</select></td></tr>
<tr><td>DNS records set</td><td><select name="dns_tpl" class="js-combo"><option value="">keep</option>{{$d := .DNSSel}}{{range .DNS}}<option value="{{.ID}}" {{if eq .ID $d}}selected{{end}}>{{.Name}}</option>{{end}}</select></td></tr>
</table>
<p><button class="lbtn primary" name="action" value="preview">Preview</button></p>
{{if .ShowResults}}
<h3>{{len .Rows}} scopes: {{.Good}} without problems{{if .Bad}}, {{.Bad}} with problems{{end}}</h3>
{{if ne .Mode "edit"}}<p class="dim">The node address of each core is derived when the change is committed, as for a scope made in the wizard.</p>{{end}}
<input type="hidden" name="digest" value="{{.Digest}}">
<table class="list" style="width:100%;table-layout:fixed">
<colgroup><col style="width:12rem"><col style="width:6rem"><col style="width:16rem"><col style="width:14rem"><col></colgroup>
<thead><tr><th>Scope</th><th>VLAN</th><th>Network</th><th>Pool</th><th>Findings</th></tr></thead>
<tbody>{{range .Rows}}<tr>
<td title="{{.Name}}">{{.Name}}</td>
<td>{{if .Old}}{{.Old.VLANID}} &rarr; {{end}}{{.New.VLANID}}</td>
<td>{{if .Old}}{{.Old.VIP}} &rarr; {{end}}{{.New.VIP}}</td>
<td>{{index .New.DHCPRange 0}} – {{index .New.DHCPRange 1}}</td>
<td>{{range .Errors}}<span class="err" title="This scope will not be staged while the problem stands.">{{.}}</span><br>{{end}}{{range .Warnings}}<span class="warn" title="Allowed, but check it.">{{.}}</span><br>{{end}}{{range .Notes}}<span class="dim">{{.}}</span><br>{{end}}{{if and .OK (not .Warnings) (not .Notes)}}<span class="dim">ok</span>{{end}}</td>
</tr>{{end}}</tbody></table>
{{if .Good}}<p style="margin-top:.8rem">{{if .Bad}}<label><input type="checkbox" name="skip"> stage only the {{.Good}} scopes without problems</label> {{end}}
<button class="lbtn primary" name="action" value="stage" {{if .Bad}}onclick="if(!this.form.skip.checked){alert('Some scopes have problems. Fix the inputs or tick the box to stage only the others.');return false}"{{end}}>Stage {{.Good}} as one pending change</button></p>{{end}}
{{end}}
</form>
`))

func batchInputFromForm(r *http.Request) batchInput {
	f := func(k string) string { return strings.TrimSpace(r.PostForm.Get(k)) }
	in := batchInput{
		Mode: f("mode"), Source: f("source"), NamePattern: f("name_pattern"), NameStart: batchAtoi(f("name_start"), 0),
		VLANFirst: batchAtoi(f("vlan_first"), 0), VLANLast: batchAtoi(f("vlan_last"), 0), VLANStep: batchAtoi(f("vlan_step"), 1),
		SubnetFirst: f("subnet_first"), SubnetLast: f("subnet_last"), Parent: f("parent"),
		WithRes: r.PostForm.Get("with_res") != "", SelFrom: batchAtoi(f("sel_from"), 0), SelTo: batchAtoi(f("sel_to"), 0),
		ChangeVLAN: r.PostForm.Get("change_vlan") != "", ChangeSubnet: r.PostForm.Get("change_subnet") != "",
	}
	if in.Mode != "add" && in.Mode != "copy" && in.Mode != "edit" {
		in.Mode = "add"
	}
	return in
}

// handleScopesBatch serves /scopes/batch: add many, copy a scope, edit many.
func handleScopesBatch(ref *configRef, store *TemplateStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := ref.Load()
		c, _, _, err := currentEditableConfig(nodesIncludingSelf(cfg))
		if err != nil {
			http.Error(w, "could not read current config: "+err.Error(), http.StatusBadGateway)
			return
		}
		data := batchPageData{DHCP: store.ByKind(TemplateKindDHCP), DNS: store.ByKind(TemplateKindDNS), ClientDNS: store.ByKind(TemplateKindClientDNS)}
		for n := range c.Scopes {
			data.Scopes = append(data.Scopes, n)
		}
		sort.Strings(data.Scopes)
		if c.Platform != nil {
			data.Workers = c.Platform.ServingInterfaces()
		}
		if r.Method != http.MethodPost {
			data.Mode = r.URL.Query().Get("mode")
			if data.Mode != "copy" && data.Mode != "edit" {
				data.Mode = "add"
			}
			data.In = batchInput{Mode: data.Mode, VLANStep: 1}
			data.WithRes = data.Mode != "add"
			renderTemplate(w, batchPageTmpl, data, "scopes-batch")
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form: "+err.Error(), http.StatusBadRequest)
			return
		}
		in := batchInputFromForm(r)
		data.Mode, data.In, data.WithRes = in.Mode, in, in.WithRes
		data.SubnetFirst, data.SubnetLast = in.SubnetFirst, in.SubnetLast
		data.DHCPSel, data.DNSSel, data.ClientSel = r.PostForm.Get("dhcp_tpl"), r.PostForm.Get("dns_tpl"), r.PostForm.Get("cdns_tpl")
		body := func(id string) string {
			if t, ok := store.Get(id); ok {
				return t.Body
			}
			return ""
		}
		in.DHCPBody, in.DNSBody, in.ClientDNS = body(data.DHCPSel), body(data.DNSSel), body(data.ClientSel)
		in.DHCPTemplate, _ = store.Get(data.DHCPSel)
		rows, err := batchBuild(c, in)
		if err != nil {
			data.Err = err.Error()
			renderTemplate(w, batchPageTmpl, data, "scopes-batch")
			return
		}
		data.Rows, data.ShowResults, data.Digest = rows, true, batchDigest(rows)
		for _, row := range rows {
			if row.OK() {
				data.Good++
			} else {
				data.Bad++
			}
		}
		if r.PostForm.Get("action") != "stage" {
			renderTemplate(w, batchPageTmpl, data, "scopes-batch")
			return
		}
		if r.PostForm.Get("digest") != data.Digest {
			data.Err = "The configuration changed since the preview. Check the preview again before staging."
			renderTemplate(w, batchPageTmpl, data, "scopes-batch")
			return
		}
		if data.Bad > 0 && r.PostForm.Get("skip") == "" {
			data.Err = "Some scopes have problems."
			renderTemplate(w, batchPageTmpl, data, "scopes-batch")
			return
		}
		if data.Good == 0 {
			data.Err = "Nothing to stage."
			renderTemplate(w, batchPageTmpl, data, "scopes-batch")
			return
		}
		candidate := make(map[string]config.ScopeConfig, len(c.Scopes)+len(rows))
		for k, v := range c.Scopes {
			candidate[k] = v
		}
		for _, row := range rows {
			if row.OK() {
				candidate[row.Name] = row.New
			}
		}
		payload := clusterPushPayloadFrom(c)
		payload.Scopes = candidate
		user, _ := userFromContext(r)
		pushCandidateAndRenderResult(w, cfg, payload, user, "/scopes/batch", "back to batch scopes")
	}
}
