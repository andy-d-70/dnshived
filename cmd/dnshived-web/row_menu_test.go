// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func renderScopes(t *testing.T, rows []scopeRow, probeHosts bool) string {
	t.Helper()
	data := scopesPageData{Rows: rows, Total: len(rows), Page: 1, TotalPages: 1, HasProbeHosts: probeHosts,
		Headers: scopeSortHeaders("scope", false, nil, probeHosts)}
	var b strings.Builder
	if err := scopesTmpl.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestScopesTmpl_RowActionsLiveInOneMenu(t *testing.T) {
	out := renderScopes(t, []scopeRow{
		{Name: "alpha", Display: "alpha"},
		{Name: "beta", Display: "beta", Disabled: true},
	}, false)
	for _, want := range []string{
		`<details class="row-menu">`, `aria-haspopup="menu"`,
		`href="/scopes/alpha"`, `action="/scopes/alpha/toggle-disabled"`, `action="/scopes/alpha/rebalance"`, `action="/scopes/alpha/delete"`,
		"Disable</button>", "Enable</button>", "Rebalance to preferred core", `class="danger"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in the row menu", want)
		}
	}
	for _, old := range []string{`class="btn-danger">delete`, `class="btn-warn">disable`, `class="btn-success">enable`} {
		if strings.Contains(out, old) {
			t.Errorf("the old button %q must be gone from the row", old)
		}
	}
	if strings.Count(out, `class="row-menu"`) != 2 {
		t.Errorf("want one menu per row, got %d", strings.Count(out, `class="row-menu"`))
	}
	for _, confirm := range []string{"stage a pending change on every configured node (disable scope alpha)", "stage a pending change on every configured node (enable scope beta)", "Really delete scope alpha", "rebalance of scope alpha"} {
		if !strings.Contains(strings.ReplaceAll(out, "&#39;", "'"), confirm) && !strings.Contains(out, confirm) {
			t.Errorf("the confirm text %q must stay on its action", confirm)
		}
	}
}

func TestScopesTmpl_RebalanceAllIsQuietRightAlignedAndSaysItIsAPendingChange(t *testing.T) {
	out := renderScopes(t, []scopeRow{{Name: "alpha", Display: "alpha"}}, false)
	for _, want := range []string{`class="btn-quiet"`, "Rebalance all&hellip;", "staged as a pending change", `action="/scopes/rebalance-all"`, "justify-content:space-between", "not a trivial change"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q", want)
		}
	}
	if strings.Contains(renderScopes(t, nil, false), `action="/scopes/rebalance-all"`) {
		t.Error("without scopes there is nothing to rebalance")
	}
}

func TestScopesAndProbesPages_CarryTheProbeDetailPopup(t *testing.T) {
	cell := []probeCellData{{Scope: "alpha", Worker: "probe", DNSText: "DNS✔", DNSClass: "ok"}}
	scopes := renderScopes(t, []scopeRow{{Name: "alpha", Display: "alpha", ProbeCells: cell}}, true)
	for _, want := range []string{`<dialog id="probe-dialog"`, `class="dim probe-detail"`, `class="probe-now-form"`, `a.probe-detail`, "fragment=1"} {
		if !strings.Contains(scopes, want) {
			t.Errorf("scope list: expected %q", want)
		}
	}
	var b strings.Builder
	data := probesPageData{ProbeHostNames: []string{"probe"}, Rows: []probeRow{{Scope: "alpha", ProbeHostCells: cell}},
		probeManagementData: probeManagementData{ProbeHostDisplayNames: map[string]string{}}}
	if err := probesTmpl.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `<dialog id="probe-dialog"`) || !strings.Contains(b.String(), `class="dim probe-detail"`) {
		t.Error("the Probes page needs the same popup")
	}
}

func TestProbeDetailFragment_IsTheContentWithoutThePage(t *testing.T) {
	data := probeDetailData{Scope: "alpha", Worker: "probe", Enabled: true, Reachable: true, ProbedAt: "2026-11-08 10:00:00 CET",
		DHCPVerdict: "ok", DHCPValid: true, DNSAnswered: true, DNSValid: true, BackHref: "/probes", BackText: "back to Probes"}
	var frag, page strings.Builder
	if err := probeDetailFragmentTmpl.ExecuteTemplate(&frag, "fragment", data); err != nil {
		t.Fatal(err)
	}
	if err := probeDetailTmpl.Execute(&page, data); err != nil {
		t.Fatal(err)
	}
	f := frag.String()
	for _, want := range []string{"Probe detail: alpha", `class="probe-now-form"`, `action="/probes/alpha/probe/refresh"`, "<h2>DHCP</h2>", "<h2>DNS</h2>", "Probed at: 2026-11-08"} {
		if !strings.Contains(f, want) {
			t.Errorf("fragment: expected %q", want)
		}
	}
	for _, not := range []string{"<!doctype", "<nav", "back to Probes"} {
		if strings.Contains(f, not) {
			t.Errorf("fragment must not carry the page chrome (%q)", not)
		}
	}
	p := page.String()
	if !strings.Contains(p, "<h2>DHCP</h2>") || !strings.Contains(p, "<!doctype") || !strings.Contains(p, "back to Probes") {
		t.Error("the full page must be unchanged: chrome plus the same body")
	}
}

func TestHandleProbeDetail_FragmentModeReturnsOnlyTheFragment(t *testing.T) {
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{"scope": "alpha", "enabled": true, "reachable": true,
			"dhcp": map[string]interface{}{"verdict": "ok", "valid": true}, "dns": map[string]interface{}{"answered": true, "valid": true}})
	}))
	defer probe.Close()
	ref := newConfigRef(&WebConfig{ProbeHosts: []NodeConfig{{Name: "probe", Addr: strings.TrimPrefix(probe.URL, "http://")}}})
	mux := http.NewServeMux()
	mux.HandleFunc("/probes/{scope}/{worker}", handleProbeDetail(ref))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/probes/alpha/probe?fragment=1", nil))

	body := rec.Body.String()
	if rec.Code != http.StatusOK || strings.Contains(body, "<!doctype") || !strings.Contains(body, "Probe detail: alpha") || !strings.Contains(body, "<h2>DHCP</h2>") {
		t.Fatalf("status %d body %q, want the bare fragment", rec.Code, body)
	}
}

func TestScopesTmpl_PreferredNodeMarkerKeepsItsSlot(t *testing.T) {
	out := renderScopes(t, []scopeRow{
		{Name: "alpha", Display: "alpha", Worker: "core-2", Preferred: "core-1", OffPreferred: true},
		{Name: "beta", Display: "beta", Worker: "core-1", Preferred: "core-1"},
	}, false)
	if got := strings.Count(out, `class="pref-slot"`); got != 2 {
		t.Errorf("every row keeps the marker slot, got %d slots for 2 rows", got)
	}
	if got := strings.Count(out, `class="offpref"`); got != 1 {
		t.Errorf("only the off-preferred row shows the marker, got %d", got)
	}
	if !strings.Contains(out, `title="not on its preferred node: served by core-2, preferred is core-1. Use Rebalance to move it back."`) {
		t.Error("the marker needs a tooltip naming both nodes")
	}
}

func TestScopesTmpl_RebalanceEntryIsGreyedWithAReason(t *testing.T) {
	out := renderScopes(t, []scopeRow{
		{Name: "alpha", Display: "alpha", RebalanceNote: "no preferred worker set for this scope"},
		{Name: "beta", Display: "beta"},
	}, false)
	if strings.Contains(out, `action="/scopes/alpha/rebalance"`) {
		t.Error("a greyed entry must not carry the form")
	}
	if !strings.Contains(out, `title="no preferred worker set for this scope"><button type="button" role="menuitem" disabled`) {
		t.Error("the greyed entry is a disabled button wrapped in a span with the reason as tooltip")
	}
	if !strings.Contains(out, `action="/scopes/beta/rebalance"`) {
		t.Error("a scope that can rebalance keeps its form")
	}
	if !strings.Contains(out, "button:not(:disabled)") {
		t.Error("the menu's keyboard navigation must skip disabled entries")
	}
}

func TestRowMenu_ListStaysHiddenUntilItIsPlaced(t *testing.T) {
	for _, want := range []string{
		".js details.row-menu:not([data-placed])>.row-menu-list{visibility:hidden}",
	} {
		if !strings.Contains(styleHTML, want) {
			t.Errorf("style lacks %q: an unplaced menu list would flash at the wrong spot", want)
		}
	}
	if !strings.Contains(navHTML, "document.documentElement.classList.add('js')") {
		t.Error("the page must mark itself as script-driven before anything is drawn, or the hiding rules never apply (and without a script the menu must keep working)")
	}
	out := renderScopes(t, []scopeRow{{Name: "alpha", Display: "alpha"}}, false)
	for _, want := range []string{"m.setAttribute('data-placed','')", "m.removeAttribute('data-placed')"} {
		if !strings.Contains(out, want) {
			t.Errorf("menu script lacks %q", want)
		}
	}
	if strings.Contains(out, "list.style.visibility='visible'") {
		t.Error("the script must not force the list visible: placement is what reveals it")
	}
}

func TestTabHost_StaysOutOfSightUntilItsTabsAreBuilt(t *testing.T) {
	for _, want := range []string{
		".js .tab-host:not(.tabs-ready):not(.tabs-skip){visibility:hidden;max-height:0;overflow:hidden;animation:dnshived-reveal 0s 2s forwards}",
		"@keyframes dnshived-reveal{to{visibility:visible;max-height:none}}",
	} {
		if !strings.Contains(styleHTML, want) {
			t.Errorf("style lacks %q", want)
		}
	}
	if !strings.Contains(navHTML+styleHTML, "host.classList.add('tabs-skip')") {
		t.Error("a tab host with a single pane never gets tabs-ready, so it must be released with tabs-skip or it stays hidden for 2 s")
	}
}

func TestScopesTmpl_TableHasFixedColumns(t *testing.T) {
	with := renderScopes(t, []scopeRow{{Name: "alpha", Display: "alpha"}}, true)
	without := renderScopes(t, []scopeRow{{Name: "alpha", Display: "alpha"}}, false)
	for name, out := range map[string]string{"with probe column": with, "without": without} {
		if !strings.Contains(out, `<table class="scope-table list-table"`) || !strings.Contains(out, "<colgroup>") {
			t.Errorf("%s: the scope list needs table-layout fixed through the scope-table class and a colgroup", name)
		}
	}
	if got := strings.Count(strings.SplitN(with, "</colgroup>", 2)[0][strings.Index(with, "<colgroup>"):], "<col "); got != 11 {
		t.Errorf("with the probe column the table has 11 columns, colgroup has %d", got)
	}
	if got := strings.Count(strings.SplitN(without, "</colgroup>", 2)[0][strings.Index(without, "<colgroup>"):], "<col "); got != 10 {
		t.Errorf("without the probe column the table has 10 columns, colgroup has %d", got)
	}
	if !strings.Contains(with, "width:22rem") {
		t.Error("the probe column keeps a fixed width that fits its text")
	}
	for _, want := range []string{
		".scope-table{table-layout:fixed;width:100%;min-width:64rem}",
		".scope-table td,.scope-table th{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}",
		"function dnshivedFitTitles(root)",
	} {
		if !strings.Contains(styleHTML+navHTML, want) {
			t.Errorf("layout lacks %q", want)
		}
	}
}
