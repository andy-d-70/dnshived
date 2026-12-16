package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"dnshived/internal/relayrender"
)

var vlanCatalogSamples = map[int][]byte{
	15:  []byte("av.example.lan"),
	19:  {1},
	26:  {5, 220},
	28:  {10, 20, 120, 255},
	40:  []byte("nis.example.lan"),
	41:  {10, 20, 0, 41, 10, 20, 0, 42},
	42:  {10, 20, 0, 123},
	44:  {10, 20, 0, 44},
	46:  {8},
	66:  []byte("pxe.example.lan"),
	67:  []byte("boot/pxelinux.0"),
	121: {24, 10, 20, 30, 10, 20, 120, 1, 0, 10, 20, 120, 1},
	252: []byte("http://wpad.example.lan/wpad.dat"),
}

// Every option the option list offers: what a client gets from the new scope must be what the old server offered.
func TestVLANOfferedOptionsAreServedUnchanged(t *testing.T) {
	for _, o := range dhcpOptionCatalog {
		if o.Code == 3 || o.Code == 6 || o.Code == 119 {
			continue // gateway and DNS are scope fields; 119 is re-encoded without compression and tested below
		}
		if _, ok := vlanCatalogSamples[o.Code]; !ok {
			t.Errorf("option %d is in the option list and has no round-trip sample", o.Code)
		}
	}
	for code, offered := range vlanCatalogSamples {
		t.Run(vlanOptionLabel(code), func(t *testing.T) {
			f := vlanFormFromOffer(vlanTestCluster(), "p", "trunk1", 120, vlanOffer{Offered: "10.20.120.143",
				Options: map[uint8][]byte{1: {255, 255, 255, 0}, 3: {10, 20, 120, 1}, uint8(code): offered}})
			f.Name, f.Parent, f.Parents = "vlan120", "trunk1", []string{"trunk1"}
			f.VIP, f.Start, f.End = "10.20.120.250", "10.20.120.100", "10.20.120.200"
			f.TakeMTU = f.MTU != ""
			for i := range f.Extra {
				f.Extra[i].Taken = true
			}
			sc, errs := vlanBuildScope(vlanTestCluster(), f)
			if len(errs) > 0 || len(sc.DHCPOptions) != 1 {
				t.Fatalf("options %q, errors %q", sc.DHCPOptions, errs)
			}
			got, served, err := relayrender.DHCPOptionBytes(sc.DHCPOptions[0])
			if err != nil || int(got) != code || !bytes.Equal(served, offered) {
				t.Fatalf("%q is served as option %d % x (%v), offered % x", sc.DHCPOptions[0], got, served, err, offered)
			}
		})
	}
}

func TestVLANSearchDomainsAreServedUnchanged(t *testing.T) {
	_, served, err := relayrender.DHCPOptionBytes("119,example.lan,lab.example.lan")
	if err != nil {
		t.Fatal(err)
	}
	if names, ok := decodeDomainSearch(served); !ok || !slices.Equal(names, []string{"example.lan", "lab.example.lan"}) {
		t.Fatalf("%q %v", names, ok)
	}
}

func TestVLANOptionValue(t *testing.T) {
	tests := []struct {
		name            string
		code            int
		raw             []byte
		display, stored string
	}{
		{"text", 66, []byte("pxe"), "pxe", "pxe"},
		{"text with a trailing NUL", 67, []byte("a.0\x00"), "a.0", "a.0"},
		{"one-byte number", 23, []byte{64}, "64", "64"},
		{"highest one-byte number", 23, []byte{255}, "255", "255"},
		{"addresses", 150, []byte{10, 20, 0, 150}, "10.20.0.150", "10.20.0.150"},
		{"default route", 121, []byte{0, 10, 20, 120, 1}, "0.0.0.0/0 via 10.20.120.1", "0.0.0.0/0,10.20.120.1"},
		{"on-link route stays exact", 121, []byte{24, 10, 20, 30, 0, 0, 0, 0}, "10.20.30.0/24 via 0.0.0.0", "18:0a:14:1e:00:00:00:00"},
		{"unknown option", 43, []byte{1, 4, 10}, "01:04:0a", "01:04:0a"},
		{"text with a newline", 66, []byte("x\ndhcp-script=/tmp/x"), "", ""},
		{"text with a comma is readable but not takeable", 67, []byte("a,b"), "a,b", ""},
		{"text with a quote", 40, []byte(`a"b`), "", ""},
		{"text with a quote where hex is exact", 252, []byte(`a"b`), "61:22:62", "61:22:62"},
		{"wpad url with a newline", 252, []byte("http://w.lan/p\n"), "http://w.lan/p (ends with a newline)", "68:74:74:70:3a:2f:2f:77:2e:6c:61:6e:2f:70:0a"},
		{"wpad url with CR LF", 252, []byte("http://w.lan/p\r\n"), "http://w.lan/p (ends with a newline)", "68:74:74:70:3a:2f:2f:77:2e:6c:61:6e:2f:70:0d:0a"},
		{"wpad with a newline inside", 252, []byte("a\nb"), "61:0a:62", "61:0a:62"},
		{"address list of the wrong length", 44, []byte{10, 20, 0}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			display, stored := vlanOptionValue(tt.code, tt.raw)
			if stored != tt.stored || (tt.display != "" && display != tt.display) {
				t.Fatalf("display %q stored %q, want %q and %q", display, stored, tt.display, tt.stored)
			}
			if strings.ContainsAny(display, "\n\"") {
				t.Fatalf("display %q", display)
			}
		})
	}
}

func TestVLANBuildScopeRefusesAnOptionItCannotKeep(t *testing.T) {
	f := vlanFormFromOffer(vlanTestCluster(), "p", "trunk1", 120, vlanOffer{Offered: "10.20.120.143",
		Options: map[uint8][]byte{1: {255, 255, 255, 0}, 3: {10, 20, 120, 1}, 67: []byte("a,b")}})
	f.Name, f.Parent, f.Parents = "vlan120", "trunk1", []string{"trunk1"}
	f.VIP, f.Start, f.End = "10.20.120.250", "10.20.120.100", "10.20.120.200"
	f.Extra[0].Taken = true
	if _, errs := vlanBuildScope(vlanTestCluster(), f); !strings.Contains(strings.Join(errs, "\n"), "cannot be taken over exactly") {
		t.Fatalf("errors %q", errs)
	}
	w := httptest.NewRecorder()
	renderTemplate(w, vlanScopeTmpl, vlanScopePage{VLAN: 120, Form: &f}, "t")
	if !strings.Contains(w.Body.String(), "set by hand") {
		t.Fatal("the form does not say the option cannot be taken")
	}
}

func TestVLANProbeAsksForEveryListedOption(t *testing.T) {
	src, err := os.ReadFile("../dnshived-probe/vlanprobe.go")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(src), "vlanProbeRequest55 = []byte{")
	list, _, ok := strings.Cut(rest, "}")
	if !ok {
		t.Fatal("request list not found")
	}
	asked := strings.Split(strings.ReplaceAll(list, " ", ""), ",")
	for _, o := range dhcpOptionCatalog {
		if !slices.Contains(asked, strconv.Itoa(o.Code)) {
			t.Errorf("option %d (%s) can be set but the VLAN probe does not ask for it", o.Code, o.Label)
		}
	}
}

func TestVLANRoutesNextToTheDefaultRoute(t *testing.T) {
	tests := []struct {
		name    string
		offered []byte
		display string
	}{
		{"default first", []byte{0, 10, 20, 120, 1, 24, 10, 30, 5, 10, 20, 120, 2}, "0.0.0.0/0 via 10.20.120.1, 10.30.5.0/24 via 10.20.120.2"},
		{"default last", []byte{24, 10, 30, 5, 10, 20, 120, 2, 0, 10, 20, 120, 1}, "10.30.5.0/24 via 10.20.120.2, 0.0.0.0/0 via 10.20.120.1"},
		{"default in the middle", []byte{8, 10, 10, 20, 120, 3, 0, 10, 20, 120, 1, 16, 10, 40, 10, 20, 120, 4}, "10.0.0.0/8 via 10.20.120.3, 0.0.0.0/0 via 10.20.120.1, 10.40.0.0/16 via 10.20.120.4"},
		{"odd prefix lengths and a host route", []byte{0, 10, 20, 120, 1, 17, 10, 50, 128, 10, 20, 120, 5, 32, 10, 60, 0, 9, 10, 20, 120, 6}, "0.0.0.0/0 via 10.20.120.1, 10.50.128.0/17 via 10.20.120.5, 10.60.0.9/32 via 10.20.120.6"},
		{"no default route gets the gateway", []byte{12, 10, 16, 10, 20, 120, 7}, "10.16.0.0/12 via 10.20.120.7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := vlanFormFromOffer(vlanTestCluster(), "p", "trunk1", 120, vlanOffer{Offered: "10.20.120.143",
				Options: map[uint8][]byte{1: {255, 255, 255, 0}, 3: {10, 20, 120, 1}, 121: tt.offered}})
			if len(f.Extra) != 1 || f.Extra[0].Display() != tt.display {
				t.Fatalf("shown as %+v", f.Extra)
			}
			f.Name, f.Parent, f.Parents = "vlan120", "trunk1", []string{"trunk1"}
			f.VIP, f.Start, f.End = "10.20.120.250", "10.20.120.100", "10.20.120.200"
			f.Extra[0].Taken = true
			sc, errs := vlanBuildScope(vlanTestCluster(), f)
			if len(errs) > 0 || len(sc.DHCPOptions) != 1 {
				t.Fatalf("options %q, errors %q", sc.DHCPOptions, errs)
			}
			if sc.Gateway != "10.20.120.1" {
				t.Fatalf("option 3 is %q", sc.Gateway)
			}
			want := tt.offered
			if !strings.Contains(tt.display, "0.0.0.0/0") {
				want = append(slices.Clone(tt.offered), 0, 10, 20, 120, 1)
			}
			code, served, err := relayrender.DHCPOptionBytes(sc.DHCPOptions[0])
			if err != nil || code != 121 || !bytes.Equal(served, want) {
				t.Fatalf("%q is served as option %d % x (%v), offered % x", sc.DHCPOptions[0], code, served, err, tt.offered)
			}
		})
	}
}

func TestVLANRoutesWithGateway(t *testing.T) {
	def := []byte{0, 10, 20, 120, 9}
	if raw, gw := vlanRoutesWithGateway(def, "10.20.120.1"); gw != "10.20.120.9" || !bytes.Equal(raw, def) {
		t.Errorf("the default route does not win: % x, %s", raw, gw)
	}
	if raw, gw := vlanRoutesWithGateway(def, ""); gw != "10.20.120.9" || !bytes.Equal(raw, def) {
		t.Errorf("option 3 is not added from the default route: % x, %s", raw, gw)
	}
	noDef := []byte{8, 10, 10, 20, 120, 3}
	if raw, gw := vlanRoutesWithGateway(noDef, ""); gw != "" || !bytes.Equal(raw, noDef) {
		t.Errorf("without any gateway something was invented: % x, %s", raw, gw)
	}
}

func TestVLANTypedGatewayAgainstTheDefaultRoute(t *testing.T) {
	for _, tt := range []struct {
		name    string
		take    bool
		typed   string
		refused bool
	}{
		{"another address", true, "10.20.120.2", true},
		{"the same address", true, "10.20.120.1", false},
		{"not taken", false, "10.20.120.2", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := vlanFormFromOffer(vlanTestCluster(), "p", "trunk1", 120, vlanOffer{Offered: "10.20.120.143",
				Options: map[uint8][]byte{1: {255, 255, 255, 0}, 3: {10, 20, 120, 1}, 121: {0, 10, 20, 120, 1}}})
			f.Name, f.Parent, f.Parents = "vlan120", "trunk1", []string{"trunk1"}
			f.VIP, f.Start, f.End = "10.20.120.250", "10.20.120.100", "10.20.120.200"
			f.TakeGateway, f.Gateway = tt.take, tt.typed
			f.Extra[0].Taken = true
			sc, errs := vlanBuildScope(vlanTestCluster(), f)
			if tt.refused {
				if !strings.Contains(strings.Join(errs, "\n"), "default route via 10.20.120.1") {
					t.Fatalf("gateway %q, errors %q", sc.Gateway, errs)
				}
			} else if len(errs) > 0 || sc.Gateway != "10.20.120.1" {
				t.Fatalf("gateway %q, errors %q", sc.Gateway, errs)
			}
		})
	}
}
