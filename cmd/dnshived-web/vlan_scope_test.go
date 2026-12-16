package main

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func vlanTestCluster() config.Cluster {
	return config.Cluster{
		Platform:      &config.Platform{},
		ScopeDefaults: &config.ScopeDefaults{NodeIPSuffixes: map[string]string{"a": "251", "b": "252", "c": "253"}},
		Scopes:        map[string]config.ScopeConfig{"office": {Parent: "trunk1", VLANID: 200, VIP: "10.20.200.1/24"}},
	}
}

func TestVLANFormFromOffer(t *testing.T) {
	o := vlanOffer{Server: "10.20.120.1", Offered: "10.20.120.143", Options: map[uint8][]byte{
		1: {255, 255, 255, 0}, 3: {10, 20, 120, 1}, 6: {10, 20, 0, 53, 10, 20, 0, 54}, 15: []byte("av.example.lan"),
		51: {0, 1, 81, 128}, 42: {10, 20, 0, 123}, 26: {5, 220}, 43: {1, 4, 10}, 53: {2}, 54: {10, 20, 120, 1},
	}}
	f := vlanFormFromOffer(vlanTestCluster(), "probe", "trunk1", 120, o)
	got := []string{f.Name, f.Network, f.VIP, f.CoreAddrs, f.Gateway, f.DNS, f.Domain, f.Lease, f.NTP, f.MTU}
	want := []string{"vlan120", "10.20.120.0/24", "10.20.120.250", "10.20.120.251, 10.20.120.252, 10.20.120.253", "10.20.120.1", "10.20.0.53, 10.20.0.54", "av.example.lan", "24h", "10.20.0.123", "1500"}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if len(f.Extra) != 1 || f.Extra[0].Value() != "43:01:04:0a" || f.Extra[0].Taken || f.TakeMTU {
		t.Fatalf("extra %+v, take MTU %v", f.Extra, f.TakeMTU)
	}
}

func TestVLANFormIgnoresAHostileDomain(t *testing.T) {
	o := vlanOffer{Offered: "10.20.120.5", Options: map[uint8][]byte{15: []byte("x\ndhcp-script=/tmp/x")}}
	if f := vlanFormFromOffer(vlanTestCluster(), "p", "trunk1", 120, o); f.Domain != "" || f.TakeDomain {
		t.Fatalf("domain %q", f.Domain)
	}
}

func TestVLANBuildScopeRefuses(t *testing.T) {
	good := vlanScopeForm{VLAN: 120, Name: "vlan120", Parent: "trunk1", Parents: []string{"trunk1"}, Network: "10.20.120.0/24",
		VIP: "10.20.120.250", Start: "10.20.120.100", End: "10.20.120.200"}
	tests := []struct {
		name string
		edit func(*vlanScopeForm)
		want string
	}{
		{"name with a path", func(f *vlanScopeForm) { f.Name = "../etc" }, "cannot be used as a scope name"},
		{"no name", func(f *vlanScopeForm) { f.Name = "" }, "cannot be used as a scope name"},
		{"existing name", func(f *vlanScopeForm) { f.Name = "office" }, "exists already"},
		{"existing VLAN", func(f *vlanScopeForm) { f.VLAN = 200 }, "already scope office"},
		{"unknown interface", func(f *vlanScopeForm) { f.Parent = "eth9" }, "serving interfaces"},
		{"no network", func(f *vlanScopeForm) { f.Network = "" }, "network:"},
		{"VIP outside", func(f *vlanScopeForm) { f.VIP = "10.9.9.9" }, "virtual address:"},
		{"no range", func(f *vlanScopeForm) { f.Start = "" }, "DHCP range, from"},
		{"domain with a newline", func(f *vlanScopeForm) { f.TakeDomain, f.Domain = true, "a\ndhcp-script=x" }, "domain:"},
		{"NTP that is text", func(f *vlanScopeForm) { f.TakeNTP, f.NTP = true, "1.2.3.4\nx" }, "NTP servers:"},
		{"DNS that is text", func(f *vlanScopeForm) { f.TakeDNS, f.DNS = true, "evil" }, "DNS servers:"},
		{"MTU", func(f *vlanScopeForm) { f.TakeMTU, f.MTU = true, "12" }, "MTU:"},
		{"raw option with text", func(f *vlanScopeForm) { f.Extra = []vlanExtraOption{{Code: 43, Hex: "zz", Taken: true}} }, "option 43"},
		{"raw option with a reserved code", func(f *vlanScopeForm) { f.Extra = []vlanExtraOption{{Code: 54, Hex: "01", Taken: true}} }, "option 54"},
		{"raw option with a huge code", func(f *vlanScopeForm) { f.Extra = []vlanExtraOption{{Code: 299, Hex: "01", Taken: true}} }, "option 299"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := good
			tt.edit(&f)
			_, errs := vlanBuildScope(vlanTestCluster(), f)
			if !strings.Contains(strings.Join(errs, "\n"), tt.want) {
				t.Fatalf("errors %q, want one with %q", errs, tt.want)
			}
		})
	}
}

func TestVLANScopePagesRender(t *testing.T) {
	f := vlanFormFromOffer(vlanTestCluster(), "p", "trunk1", 120, vlanOffer{Server: "<i>", Offered: "10.20.120.5"})
	for name, page := range map[string]vlanScopePage{
		"form":  {VLAN: 120, Form: &f},
		"pick":  {VLAN: 120, Offers: []vlanPick{{vlanScopeForm: f, OfferJSON: "{}"}, {vlanScopeForm: f, OfferJSON: "{}"}}},
		"error": {VLAN: 120, Errors: []string{"<b>x</b>"}},
	} {
		w := httptest.NewRecorder()
		renderTemplate(w, vlanScopeTmpl, page, "t")
		b := w.Body.String()
		if !strings.Contains(b, "VLAN 120") || strings.Contains(b, "<i>") || strings.Contains(b, "<b>x</b>") {
			t.Errorf("%s page broken or unescaped:\n%s", name, b)
		}
	}
}

func TestVLANBuildScopeStagesDisabled(t *testing.T) {
	f := vlanScopeForm{VLAN: 120, Name: "vlan120", Parent: "trunk1", Parents: []string{"trunk1"}, Network: "10.20.120.0/24",
		VIP: "10.20.120.250", Start: "10.20.120.100", End: "10.20.120.200", TakeGateway: true, Gateway: "10.20.120.1",
		TakeDomain: true, Domain: "av.example.lan", TakeSearch: true, Search: "example.lan, lab.example.lan", TakeLease: true, Lease: "24h", TakeNTP: true, NTP: "10.20.0.123",
		Extra: []vlanExtraOption{{Code: 43, Hex: "01:04:0a", Taken: true}, {Code: 66, Hex: "61"}}}
	sc, errs := vlanBuildScope(vlanTestCluster(), f)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if !sc.DNSMasqDisabled || sc.VLANID != 120 || sc.VIP != "10.20.120.250/24" || sc.Gateway != "10.20.120.1" {
		t.Fatalf("%+v", sc)
	}
	if want := []string{"15,av.example.lan", "119,example.lan,lab.example.lan", "42,10.20.0.123", "43,01:04:0a"}; !slices.Equal(sc.DHCPOptions, want) {
		t.Fatalf("options %q", sc.DHCPOptions)
	}
}

func TestVLANFormVIPDefault(t *testing.T) {
	o := vlanOffer{Offered: "10.20.120.143"}
	tests := []struct {
		name, suffix, mgmt, want string
	}{
		{"the vip suffix wins", "7", "192.0.2.10/24", "10.20.120.7"},
		{"empty: the management VIP's last number", "", "192.0.2.10/24", "10.20.120.10"},
		{"neither", "", "", "10.20.120.250"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := config.Cluster{ScopeDefaults: &config.ScopeDefaults{VIPSuffix: tt.suffix}}
			if tt.mgmt != "" {
				c.MgmtVIP = &config.MgmtVIPConfig{VIP: tt.mgmt}
			}
			if f := vlanFormFromOffer(c, "p", "trunk1", 120, o); f.VIP != tt.want {
				t.Fatalf("got %s, want %s", f.VIP, tt.want)
			}
		})
	}
}

func TestVLANProbeResultPage(t *testing.T) {
	offer := []vlanPick{{vlanScopeForm: vlanScopeForm{Server: "10.20.120.1"}, OfferJSON: "{}"}}
	tests := []struct {
		name         string
		page         vlanScopePage
		want, unwant string
	}{
		{"an answer, no scope yet", vlanScopePage{VLAN: 120, Probed: true, Offers: offer}, "Create a scope from this", "This VLAN is scope"},
		{"an answer on a scope's VLAN", vlanScopePage{VLAN: 120, Probed: true, Scope: "office", Offers: offer}, "This VLAN is scope", "Create a scope from this"},
		{"no answer", vlanScopePage{VLAN: 120, Probed: true}, "No DHCP server answered", "Create a scope from this"},
		{"no answer on a scope's VLAN", vlanScopePage{VLAN: 120, Probed: true, Scope: "office"}, "Probe again", "by hand"},
		{"the probe failed", vlanScopePage{VLAN: 120, Errors: []string{"the probe host did not answer"}}, "did not answer", "No DHCP server answered"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			renderTemplate(w, vlanScopeTmpl, tt.page, "t")
			if b := w.Body.String(); !strings.Contains(b, tt.want) || strings.Contains(b, tt.unwant) {
				t.Fatalf("want %q and not %q in:\n%s", tt.want, tt.unwant, b)
			}
		})
	}
}

func TestVLANsSeenEveryRowCanBeProbed(t *testing.T) {
	w := httptest.NewRecorder()
	renderTemplate(w, vlansSeenTmpl, vlansSeenData{Rows: []vlansSeenRow{{Host: "p", Probe: true}, {Host: "p", Probe: true, AddURL: "/scopes/wizard"}}}, "t")
	if n := strings.Count(w.Body.String(), ">Probe DHCP<"); n != 2 {
		t.Fatalf("%d buttons", n)
	}
}

func TestVLANBuildScopeRefusesABadSearchDomain(t *testing.T) {
	f := vlanScopeForm{VLAN: 120, Name: "vlan120", Parent: "trunk1", Parents: []string{"trunk1"}, Network: "10.20.120.0/24",
		VIP: "10.20.120.250", Start: "10.20.120.100", End: "10.20.120.200", TakeSearch: true, Search: "example.lan, not_a_domain!"}
	if _, errs := vlanBuildScope(vlanTestCluster(), f); !strings.Contains(strings.Join(errs, "\n"), "search domains") {
		t.Fatalf("errors %q", errs)
	}
}
