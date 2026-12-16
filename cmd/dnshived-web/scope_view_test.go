package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestScopeFacts_GatewayReplacedByOption3(t *testing.T) {
	for _, tt := range []struct {
		name              string
		options, defaults []string
		warn              string
	}{
		{"no option 3", []string{"42,10.0.0.5"}, nil, ""},
		{"same address", []string{"option:router,10.0.0.1"}, nil, ""},
		{"other address", []string{"3,10.0.0.254"}, nil, "clients get 10.0.0.254"},
		{"from the cluster default", nil, []string{"option:router,10.0.0.9"}, "clients get 10.0.0.9"},
		{"own options hide the default", []string{"42,10.0.0.5"}, []string{"3,10.0.0.9"}, ""},
		{"tagged only", []string{"tag:phones,3,10.0.0.9"}, nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := scopeDetailData{Gateway: "10.0.0.1", DefaultDHCPOptions: tt.defaults, EditScope: config.ScopeConfig{DHCPOptions: tt.options}}
			got := d.Facts()[2].Warn
			if (tt.warn == "") != (got == "") || !strings.Contains(got, tt.warn) {
				t.Fatalf("warning %q, want %q", got, tt.warn)
			}
		})
	}
}

func TestScopeDetail_SectionOrder(t *testing.T) {
	data := scopeDetailData{Scope: "office", ConfigOK: true, OwnServers: true, ShelfCount: 3}
	var b strings.Builder
	if err := scopeDetailTmpl.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	out, last := b.String(), -1
	for _, want := range []string{`class="sc-usage"`, `data-sec="edit" id="edit"><summary>`, `data-sec="reservations" id="reservations" open`, "Add from shelf (3)", `data-sec="leases"`, `data-sec="authority" id="authority"><summary>`} {
		at := strings.Index(out, want)
		if at <= last {
			t.Fatalf("%q at %d, after %d", want, at, last)
		}
		last = at
	}
}

func TestScopeDetail_FailingCheckOpensAuthority(t *testing.T) {
	var data scopeDetailData
	if err := json.Unmarshal([]byte(`{"checks":[{"name":"owned","pass":false}]}`), &data.Check); err != nil {
		t.Fatal(err)
	}
	if !data.AuthorityProblem() {
		t.Fatal("a failing check must open the section")
	}
	data.EditScope.DNSMasqDisabled = true
	if data.AuthorityProblem() {
		t.Fatal("a disabled scope is not a problem")
	}
}

func TestLeaseShelfRows(t *testing.T) {
	c := config.Cluster{
		ReservationShelf: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.0.0.10", Hostname: "nas"}},
		Scopes:           map[string]config.ScopeConfig{"office": {Reservations: []config.Reservation{{MAC: "02:00:00:00:00:02", IP: "10.0.0.20"}}}},
	}
	rows, left := leaseShelfRows(c, "office", []leaseRow{
		{MAC: "02:00:00:00:00:01", IP: "10.0.0.101", Hostname: "shelved"},
		{MAC: "02:00:00:00:00:02", IP: "10.0.0.102", Hostname: "reserved"},
		{MAC: "02:00:00:00:00:03", IP: "10.0.0.103", Hostname: "NAS"},
		{MAC: "02:00:00:00:00:04", IP: "10.0.0.104", Hostname: "bad name!"},
		{MAC: "02:00:00:00:00:05", IP: "10.0.0.105", Hostname: "cam"},
		{MAC: "02:00:00:00:00:06", IP: "10.0.0.106", Hostname: "CAM"},
	})
	var got []string
	for _, r := range rows {
		got = append(got, r.IP+"="+r.Host)
	}
	if want := "10.0.0.103=,10.0.0.104=,10.0.0.105=cam,10.0.0.106="; strings.Join(got, ",") != want {
		t.Fatalf("rows %v", got)
	}
	if len(left) != 5 {
		t.Fatalf("notes %q", left)
	}
	next, added, refused := resApplyToShelf(c, resCheckImportTo(c, "", rows, true), map[int]bool{0: true, 1: true, 2: true, 3: true}, func() string { return "id" })
	if added != 4 || len(refused) != 0 || len(shelfAll(next)) != 5 {
		t.Fatalf("added %d, refused %q, shelf %+v", added, refused, shelfAll(next))
	}
	if shelfAll(next)[0].Hostname != "nas" || len(c.Scopes["office"].Reservations) != 1 {
		t.Fatal("an existing entry or the scope was changed")
	}
}

func TestWritePingJSON(t *testing.T) {
	w := httptest.NewRecorder()
	writePingJSON(w, []noticeRow{{IP: "10.0.0.1", Result: "answers"}, {IP: "10.0.0.2", Result: "no answer"}})
	if got := w.Body.String(); got != "{\"10.0.0.1\":\"answers\",\"10.0.0.2\":\"no answer\"}\n" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%q", got)
	}
}
