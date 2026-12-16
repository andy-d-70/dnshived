package main

import (
	"encoding/binary"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestResImportFormats(t *testing.T) {
	const mac, ip = "02:00:5e:10:00:11", "192.168.50.11"
	tests := []struct {
		name, in, label, host string
	}{
		{"dnsmasq", "dhcp-host=" + mac + "," + ip + ",ap-01\n", "dnsmasq", "ap-01"},
		{"dnsmasq any order in a conf", "# x\ninterface=eth0\ndhcp-range=192.168.50.100,192.168.50.200,12h\ndhcp-host = ap-01," + ip + "," + mac + ",12h # ap\n", "dnsmasq", "ap-01"},
		{"dnsmasq hosts file", mac + ",set:wifi," + ip + ",ap-01,infinite\n", "dnsmasq", "ap-01"},
		{"isc", "subnet 192.168.50.0 netmask 255.255.255.0 {\n  host ap-01 {\n    hardware ethernet " + mac + "; # c\n    fixed-address " + ip + ";\n  }\n}\n", "ISC dhcpd.conf", "ap-01"},
		{"isc host-name option", `host x { option host-name "ap-01"; fixed-address ` + ip + `; hardware ethernet ` + mac + `; }`, "ISC dhcpd.conf", "ap-01"},
		{"kea", "// kea\n{ \"Dhcp4\": { /* c */ \"subnet4\": [ { \"reservations\": [ # c\n {\"hw-address\":\"" + mac + "\",\"ip-address\":\"" + ip + "\",\"hostname\":\"ap-01\"} ] } ] } }", "Kea JSON", "ap-01"},
		{"mikrotik", "# export\n/ip pool\nadd name=p ranges=10.0.0.1\n/ip dhcp-server lease\nadd address=" + ip + " comment=\"front \\\"desk\\\"\" \\\n    mac-address=" + mac + " server=dhcp1\n", "MikroTik", ""},
		{"mikrotik slash form on one line", "/ip/dhcp-server/lease add mac-address=" + mac + " address=" + ip + "\n", "MikroTik", ""},
		{"opnsense kea", "<opnsense><OPNsense><Kea><dhcp4><reservations><reservation uuid=\"a\"><ip_address>" + ip + "</ip_address><hw_address>" + mac + "</hw_address><hostname>ap-01</hostname></reservation></reservations></dhcp4></Kea></OPNsense></opnsense>", "XML (pfSense, OPNsense, Windows)", "ap-01"},
		{"opnsense dnsmasq", "<opnsense><dnsmasq><hosts><host>nas</host><ip>10.0.0.9</ip></hosts><hosts><host>ap-01</host><ip>" + ip + "</ip><hwaddr>" + mac + "</hwaddr></hosts></dnsmasq></opnsense>", "XML (pfSense, OPNsense, Windows)", "ap-01"},
		{"windows", "<DHCPServer><IPv4><Scopes><Scope><ScopeId>192.168.50.0</ScopeId><Reservations><Reservation><Name>AP-01.example.lan</Name><IPAddress>" + ip + "</IPAddress><ClientId>02-00-5e-10-00-11</ClientId></Reservation></Reservations></Scope></Scopes></IPv4></DHCPServer>", "XML (pfSense, OPNsense, Windows)", "ap-01"},
		{"plain lines stay plain", ip + "  ap-01  " + mac + "\n", "lines or CSV", "ap-01"},
		{"csv with id: in a description stays csv", "ip,hostname,mac,description\n" + ip + ",ap-01," + mac + ",id: 7\n", "lines or CSV", "ap-01"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, err := resParseImport([]byte(tt.in))
			if err != nil || len(g) != 1 || len(g[0].Rows) != 1 {
				t.Fatalf("groups %+v err %v", g, err)
			}
			r := g[0].Rows[0]
			if g[0].Format != tt.label || r.IP != ip || normalizeMAC(r.MAC) != mac || r.Host != tt.host || r.Bad != "" {
				t.Fatalf("read as %q: %+v", g[0].Format, r)
			}
			if got := resCheckImportTo(importTestCluster(), "", g[0].Rows, true); got[0].Status == resErr {
				t.Fatalf("refused: %s", got[0].Note())
			}
		})
	}
}

func TestResImportFormatsRefuseWithAReason(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"dnsmasq ignore", "dhcp-host=02:00:5e:10:00:11,ignore", "ignore this client"},
		{"dnsmasq two MACs", "dhcp-host=02:00:5e:10:00:11,02:00:5e:10:00:12,192.168.50.11", "several MAC"},
		{"dnsmasq wildcard", "dhcp-host=02:00:5e:*:*:*,192.168.50.11", "wildcard"},
		{"dnsmasq IPv6 only", "dhcp-host=02:00:5e:10:00:11,[2001:db8::1]", "IPv6"},
		{"isc without address", "host a { hardware ethernet 02:00:5e:10:00:11; }", "no IP address"},
		{"kea duid", `{"reservations":[{"duid":"01:02","ip-address":"192.168.50.11"}]}`, "identified by duid"},
		{"kea IPv6", `{"reservations":[{"hw-address":"02:00:5e:10:00:11","ip-addresses":["2001:db8::1"]}]}`, "IPv6"},
		{"mikrotik disabled", "/ip dhcp-server lease\nadd address=192.168.50.11 disabled=yes mac-address=02:00:5e:10:00:11", "disabled on the router"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, err := resParseImport([]byte(tt.in))
			if err != nil || len(g) != 1 || len(g[0].Rows) != 1 {
				t.Fatalf("groups %+v err %v", g, err)
			}
			got := resCheckImportTo(importTestCluster(), "", g[0].Rows, true)[0]
			if got.Status != resErr || !strings.Contains(got.Note(), tt.want) {
				t.Fatalf("%s: %q, want refused with %q", got.Status, got.Note(), tt.want)
			}
		})
	}
}

func TestResImportFormatsKeepNothingElseOfAnXMLFile(t *testing.T) {
	in := "<opnsense><system><password>topsecret</password></system><OPNsense><Kea><ctrl_agent><secret>topsecret</secret></ctrl_agent><dhcp4><reservations><reservation><ip_address>192.168.50.11</ip_address><hw_address>02:00:5e:10:00:11</hw_address></reservation></reservations></dhcp4></Kea></OPNsense></opnsense>"
	g, err := resParseImport([]byte(in))
	if err != nil || strings.Contains(string(mustJSON(t, g)), "topsecret") {
		t.Fatalf("%v %+v", err, g)
	}
}

func TestResImportFormatsUTF16(t *testing.T) {
	src := `<?xml version="1.0" encoding="utf-16"?><DHCPServer><IPv4><Scopes><Scope><Reservations><Reservation><IPAddress>192.168.50.11</IPAddress><ClientId>02-00-5e-10-00-11</ClientId></Reservation></Reservations></Scope></Scopes></IPv4></DHCPServer>`
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(src)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	g, err := resParseImport(b)
	if err != nil || len(g) != 1 || g[0].Rows[0].IP != "192.168.50.11" {
		t.Fatalf("%v %+v", err, g)
	}
}

func TestResImportFormatsOverride(t *testing.T) {
	in := []byte("02:00:5e:10:00:11,192.168.50.11,ap-01,12h\n")
	g, err := resParseImportAs(in, "dnsmasq")
	if err != nil || g[0].Rows[0].Lease != "12h" || g[0].Format != "dnsmasq" {
		t.Fatalf("%v %+v", err, g)
	}
	if _, err := resParseImportAs(in, "isc"); err == nil {
		t.Fatal("a chosen format that finds nothing must say so")
	}
}

func TestResImportFormatsBrokenInput(t *testing.T) {
	for name, in := range map[string]string{
		"isc unclosed block":  "host a { hardware ethernet 02:00:5e:10:00:11;",
		"isc unclosed quote":  `host a { option host-name "x; }`,
		"kea broken":          `{"reservations":[`,
		"kea unclosed string": `{"a":"b\`,
		"kea without any":     `{"Dhcp4":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := resParseImport([]byte(in)); err == nil {
				t.Fatal("no error")
			}
		})
	}
}

func TestResImportFormatsInThePages(t *testing.T) {
	w := httptest.NewRecorder()
	renderTemplate(w, resImportFormTmpl, resImportFormData{}, "t")
	for _, f := range resImportFormats {
		if !strings.Contains(w.Body.String(), `<option value="`+f.Key+`">`) {
			t.Errorf("no option for %s", f.Key)
		}
	}
	w = httptest.NewRecorder()
	renderTemplate(w, resImportPreviewTmpl, resImportPreviewData{Read: "Kea JSON"}, "t")
	if !strings.Contains(w.Body.String(), "Read as Kea JSON.") {
		t.Error("the preview does not say what the input was read as")
	}
}
