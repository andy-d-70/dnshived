package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestTemplateGatewaysFor(t *testing.T) {
	tests := []struct {
		name, body, vip, want string
		changes               []string
	}{
		{"router", "3,10.0.0.1", "10.20.120.250/24", "3,10.20.120.1", []string{"10.0.0.1 → 10.20.120.1"}},
		{"two routers", "3,10.0.0.1,10.0.0.2", "10.20.120.250/24", "3,10.20.120.1,10.20.120.2", []string{"10.0.0.1 → 10.20.120.1", "10.0.0.2 → 10.20.120.2"}},
		{"named router", "option:router,10.0.0.254", "10.20.7.1/24", "option:router,10.20.7.254", []string{"10.0.0.254 → 10.20.7.254"}},
		{"routes keep their destinations", "121,0.0.0.0/0,10.0.0.1,172.16.0.0/12,10.0.0.2", "10.20.120.250/24", "121,0.0.0.0/0,10.20.120.1,172.16.0.0/12,10.20.120.2", []string{"10.0.0.1 → 10.20.120.1", "10.0.0.2 → 10.20.120.2"}},
		{"tagged, with prefix", "dhcp-option=tag:av,3,10.0.0.1", "10.20.120.250/24", "dhcp-option=tag:av,3,10.20.120.1", []string{"10.0.0.1 → 10.20.120.1"}},
		{"wider network", "3,10.0.0.1", "172.20.0.5/16", "3,172.20.0.1", []string{"10.0.0.1 → 172.20.0.1"}},
		{"already inside", "3,10.20.120.1", "10.20.120.250/24", "3,10.20.120.1", nil},
		{"on-link route", "121,10.9.0.0/16,0.0.0.0", "10.20.120.250/24", "121,10.9.0.0/16,0.0.0.0", nil},
		{"would be the network address", "3,10.0.1.0", "10.20.120.250/24", "3,10.0.1.0", nil},
		{"other options stay", "42,10.0.0.1\n6,10.0.0.1", "10.20.120.250/24", "42,10.0.0.1\n6,10.0.0.1", nil},
		{"no scope address", "3,10.0.0.1", "", "3,10.0.0.1", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changes := templateGatewaysFor(tt.body, tt.vip)
			if got != tt.want || !slices.Equal(changes, tt.changes) {
				t.Fatalf("got %q %q, want %q %q", got, changes, tt.want, tt.changes)
			}
		})
	}
}

func TestLinkedTemplateGatewaysOnlyWhenGeneric(t *testing.T) {
	for _, generic := range []bool{false, true} {
		s := &TemplateStore{}
		id := s.Upsert("", "gw", "", TemplateKindDHCP, "3,10.0.0.1")
		s.SetGenericGateways(id, generic)
		set := s.UpsertOptionSet("", "set", "", map[TemplateKind]string{TemplateKindDHCP: id})
		for _, link := range []config.ContentLink{{Kind: ContentLinkKindTemplate, SourceID: id}, {Kind: ContentLinkKindOptionSet, SourceID: set}} {
			out, _ := propagateLinkedScopes(map[string]config.ScopeConfig{"a": {VIP: "10.20.120.250/24", ContentLinks: map[string]config.ContentLink{"dhcp_options": link}}}, s)
			want := "3,10.0.0.1"
			if generic {
				want = "3,10.20.120.1"
			}
			if got := out["a"].DHCPOptions; !slices.Equal(got, []string{want}) {
				t.Errorf("generic=%v via %s: %q, want %q", generic, link.Kind, got, want)
			}
		}
	}
}

func TestUpsertKeepsGenericGateways(t *testing.T) {
	s := &TemplateStore{}
	id := s.Upsert("", "gw", "", TemplateKindDHCP, "3,10.0.0.1")
	s.SetGenericGateways(id, true)
	s.Upsert(id, "gw", "", TemplateKindDHCP, "3,10.0.0.2")
	if got, _ := s.Get(id); !got.GenericGateways {
		t.Fatal("an edit of the body dropped the flag")
	}
}

func TestGatewayHintBeforeApply(t *testing.T) {
	s := &TemplateStore{}
	id := s.Upsert("", "gw", "", TemplateKindDHCP, "3,10.0.0.1")
	s.SetGenericGateways(id, true)
	links := map[string]config.ContentLink{"dhcp_options": {Kind: ContentLinkKindTemplate, SourceID: id}}
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {VIP: "10.20.120.250/24"}}}
	w := httptest.NewRecorder()
	applyLinksWithCollisionGate(w, httptest.NewRequest(http.MethodPost, "/rollout", nil), &WebConfig{}, s, c,
		map[string]bool{"office": true}, links, false, nil, "", "/rollout", "/rollout", "back")
	if b := w.Body.String(); !strings.Contains(b, "office: 10.0.0.1 → 10.20.120.1") || !strings.Contains(b, `name="confirmed"`) {
		t.Fatalf("no confirmation with the new gateway:\n%s", b)
	}
}

func TestTemplateRowsForScope(t *testing.T) {
	rows := templateRowsForScope(buildTemplateRows([]Template{{ID: "gw", Name: "gw", Kind: TemplateKindDHCP, Body: "3,10.0.0.1", GenericGateways: true}}), "10.20.120.250/24")
	html := string(wizardTemplateButtonsHTML(TemplateKindDHCP, "x", rows))
	for _, want := range []string{"3,10.20.120.1", "10.0.0.1 → 10.20.120.1", ">DHCP</span>"} {
		if !strings.Contains(html, want) {
			t.Errorf("%q is missing in:\n%s", want, html)
		}
	}
}

func TestNewTemplateReturnsToItsOwnPage(t *testing.T) {
	for kind, want := range map[string]string{"dhcp": "/config/dhcp#tab-templates", "client-dns": "/config/dhcp#tab-templates", "dns": "/config/dns#tab-templates"} {
		body := map[string]string{"dhcp": "3,10.0.0.1", "client-dns": "10.0.0.53", "dns": "A|a.lan|10.0.0.5"}[kind]
		form := url.Values{"action": {"create"}, "name": {"t"}, "kind": {kind}, "body": {body}, "generic_gateways": {"on"}}
		r := httptest.NewRequest(http.MethodPost, "/templates/new", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ref := &configRef{}
		ref.Store(&WebConfig{TemplatesFile: filepath.Join(t.TempDir(), "t.json")})
		s := &TemplateStore{}
		w := httptest.NewRecorder()
		handleTemplateNew(ref, s)(w, r)
		if got := w.Header().Get("Location"); got != want {
			t.Errorf("%s: redirected to %q, want %q (%d %s)", kind, got, want, w.Code, w.Body)
		}
		if kind == "dhcp" && !s.Templates[0].GenericGateways {
			t.Error("the ticked box was not saved")
		}
	}
}

func TestDHCPTabsHaveTemplates(t *testing.T) {
	if !strings.Contains(string(dhcpTabs("/hosts")), `href="/config/dhcp#tab-templates">Templates</a>`) {
		t.Fatal("no Templates tab on the page the DHCP menu opens")
	}
}

func TestGenericTemplateIsStoredAsItsOwnKind(t *testing.T) {
	in := []Template{{ID: "gw", Kind: TemplateKindDHCP, Body: "3,10.0.0.1", GenericGateways: true}, {ID: "ntp", Kind: TemplateKindDHCP, Body: "42,10.0.0.9"}}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var older []struct{ ID, Kind string }
	if err := json.Unmarshal(raw, &older); err != nil {
		t.Fatal(err)
	}
	if older[0].Kind != "dhcp-generic" || older[1].Kind != "dhcp" {
		t.Fatalf("an older web would read %+v", older)
	}
	var back []Template
	if err := json.Unmarshal(raw, &back); err != nil || !slices.Equal(back, in) {
		t.Fatalf("read back %+v (%v)", back, err)
	}
}

func TestLinkedGatewayChanges(t *testing.T) {
	link := map[string]config.ContentLink{"dhcp_options": {Kind: ContentLinkKindTemplate, SourceID: "gw"}}
	scopes := map[string]config.ScopeConfig{"office": {VIP: "10.20.120.250/24", DHCPOptions: []string{"3,10.20.120.1", "42,10.0.0.9"}, ContentLinks: link}}
	store := func(body string, generic bool) *TemplateStore {
		return &TemplateStore{Templates: []Template{{ID: "gw", Kind: TemplateKindDHCP, Body: body, GenericGateways: generic}}}
	}
	before := store("3,10.0.0.1\n42,10.0.0.9", true)
	tests := []struct {
		name  string
		after *TemplateStore
		want  []string
	}{
		{"nothing changed", before, nil},
		{"only another option changed", store("3,10.0.0.1\n42,10.0.0.10", true), nil},
		{"new gateway", store("3,10.0.0.2\n42,10.0.0.9", true), []string{"office: 3,10.20.120.1 → 3,10.20.120.2"}},
		{"generic switched off", store("3,10.0.0.1\n42,10.0.0.9", false), []string{"office: 3,10.20.120.1 → 3,10.0.0.1"}},
		{"gateway removed", store("42,10.0.0.9", true), []string{"office: 3,10.20.120.1 → none"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := linkedGatewayChanges(scopes, before, tt.after); !slices.Equal(got, tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
