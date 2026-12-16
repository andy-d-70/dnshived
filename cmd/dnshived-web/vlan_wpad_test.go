package main

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestVLANWPADViaDNS(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	found := []netip.Addr{netip.MustParseAddr("10.20.0.80")}
	tests := []struct {
		name                string
		dns, domain, search string
		answers             map[string][]netip.Addr
		err                 error
		want                string
		asked               []string
	}{
		{"found in the domain", "10.20.0.53", "example.lan", "", map[string][]netip.Addr{"wpad.example.lan": found}, notFound, "wpad.example.lan → 10.20.0.80", []string{"wpad.example.lan"}},
		{"found in a search domain", "10.20.0.53", "a.lan", "a.lan, b.lan", map[string][]netip.Addr{"wpad.b.lan": found}, notFound, "wpad.b.lan → 10.20.0.80", []string{"wpad.a.lan", "wpad.b.lan"}},
		{"not found", "10.20.0.53, 10.20.0.54", "example.lan", "", nil, notFound, "not found: wpad.example.lan", []string{"wpad.example.lan"}},
		{"four names at most", "10.20.0.53", "a.lan", "b.lan, c.lan, d.lan, e.lan", nil, notFound, "not found: wpad.a.lan, wpad.b.lan, wpad.c.lan, wpad.d.lan", []string{"wpad.a.lan", "wpad.b.lan", "wpad.c.lan", "wpad.d.lan"}},
		{"server does not answer", "10.20.0.53", "a.lan", "b.lan", nil, errors.New("i/o timeout"), "could not ask 10.20.0.53 from this web server", []string{"wpad.a.lan"}},
		{"public server is not asked", "203.0.113.53", "example.lan", "", nil, notFound, "not checked: 203.0.113.53 is not a private address", nil},
		{"loopback is not asked", "127.0.0.1", "example.lan", "", nil, notFound, "not checked: 127.0.0.1 is not a private address", nil},
		{"no server", "", "example.lan", "", nil, notFound, "not checked: no DNS server offered", nil},
		{"no domain", "10.20.0.53", "", "", nil, notFound, "not checked: no domain offered", nil},
	}
	old := vlanWPADLookup
	t.Cleanup(func() { vlanWPADLookup = old })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var asked []string
			vlanWPADLookup = func(_ context.Context, _ netip.Addr, name string) ([]netip.Addr, error) {
				asked = append(asked, name)
				if a, ok := tt.answers[name]; ok {
					return a, nil
				}
				return nil, tt.err
			}
			if got := vlanWPADViaDNS(context.Background(), tt.dns, tt.domain, tt.search); got != tt.want || !slices.Equal(asked, tt.asked) {
				t.Fatalf("got %q after asking %q, want %q after %q", got, asked, tt.want, tt.asked)
			}
		})
	}
}

func TestVLANWPADRowFollowsOption252(t *testing.T) {
	old := vlanWPADLookup
	t.Cleanup(func() { vlanWPADLookup = old })
	vlanWPADLookup = func(context.Context, netip.Addr, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.0.80")}, nil
	}
	f := vlanFormFromOffer(vlanTestCluster(), "p", "trunk1", 120, vlanOffer{Server: "10.20.120.2", Offered: "10.20.120.143",
		Options: map[uint8][]byte{6: {10, 20, 0, 53}, 15: []byte("example.lan")}})
	offers := []vlanPick{{vlanScopeForm: f}}
	vlanCheckWPAD(context.Background(), offers)
	w := httptest.NewRecorder()
	renderTemplate(w, vlanScopeTmpl, vlanScopePage{VLAN: 120, Offers: offers}, "t")
	body := w.Body.String()
	i, j := strings.Index(body, "not sent</td></tr>\n<tr><td>WPAD via DNS"), strings.Index(body, "wpad.example.lan → 10.20.0.80")
	if i < 0 || j < i {
		t.Fatalf("no WPAD via DNS row behind option 252:\n%s", body)
	}
}
