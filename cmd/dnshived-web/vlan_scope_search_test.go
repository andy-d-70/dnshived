package main

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestDecodeDomainSearch(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"two names", "\x07example\x03lan\x00\x03lab\x07example\x03org\x00", []string{"example.lan", "lab.example.org"}},
		{"compressed", "\x07example\x03lan\x00\x03lab\xc0\x00", []string{"example.lan", "lab.example.lan"}},
		{"empty", "", nil},
		{"cut off", "\x07exam", nil},
		{"no terminator", "\x03lan", nil},
		{"pointer to itself", "\xc0\x00", nil},
		{"pointer loop", "\x03lan\xc0\x00", nil},
		{"pointer forward", "\xc0\x05\x00", nil},
		{"markup in a label", "\x03<b>\x00", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := decodeDomainSearch([]byte(tt.in))
			if ok != (tt.want != nil) || !slices.Equal(got, tt.want) {
				t.Fatalf("got %q %v, want %q", got, ok, tt.want)
			}
		})
	}
}

func TestVLANFormSearchDomains(t *testing.T) {
	o := vlanOffer{Offered: "10.20.120.143", Options: map[uint8][]byte{
		119: []byte("\x07example\x03lan\x00\x03lab\xc0\x00"), 42: {10, 20, 0, 123}, 26: {5, 220}}}
	f := vlanFormFromOffer(config.Cluster{}, "p", "trunk1", 120, o)
	if f.Search != "example.lan, lab.example.lan" || !f.TakeSearch {
		t.Fatalf("search %q take %v", f.Search, f.TakeSearch)
	}
	if slices.ContainsFunc(f.Extra, func(e vlanExtraOption) bool { return e.Code == 119 }) {
		t.Fatal("option 119 is listed as not interpreted too")
	}
	for name, page := range map[string]vlanScopePage{
		"card": {VLAN: 120, Probed: true, Offers: []vlanPick{{vlanScopeForm: f, OfferJSON: "{}"}}},
		"form": {VLAN: 120, Form: &f},
	} {
		w := httptest.NewRecorder()
		renderTemplate(w, vlanScopeTmpl, page, "t")
		b := w.Body.String()
		for _, want := range []string{"example.lan, lab.example.lan", "10.20.0.123", "1500"} {
			if !strings.Contains(b, want) {
				t.Errorf("%s: %q missing", name, want)
			}
		}
	}
	o.Options[119] = []byte{0xc0, 0}
	if f := vlanFormFromOffer(config.Cluster{}, "p", "trunk1", 120, o); !slices.ContainsFunc(f.Extra, func(e vlanExtraOption) bool { return e.Code == 119 }) {
		t.Fatal("an unreadable option 119 must stay visible")
	}
}
