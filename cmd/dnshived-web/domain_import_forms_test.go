package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func importedLines(t *testing.T, domain, text string) []string {
	t.Helper()
	var out []string
	for _, r := range parseImport(domain, nil, text) {
		if r.Status != "new" {
			t.Fatalf("%q: %s %s", r.Raw, r.Status, r.Note)
		}
		out = append(out, r.Line)
	}
	return out
}

func TestImportReadsBareHostnamesCSVAndHostsFiles(t *testing.T) {
	got := importedLines(t, "office.lan", "printer 10.0.0.5\nnas.office.lan 10.0.0.6\noffice.lan 10.0.0.7\n10.0.0.8 cam1 cam1-alias\nv6host fd00::5\n")
	want := []string{"A|printer|10.0.0.5", "A|nas|10.0.0.6", "A|@|10.0.0.7", "A|cam1|10.0.0.8", "A|cam1-alias|10.0.0.8", "AAAA|v6host|fd00::5"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %q want %q", i, got[i], want[i])
		}
	}
	csvText := "name,ttl,type,data\nweb,300,A,10.0.0.9\nmail.office.lan,,MX,\"10 mx.office.lan.\"\n@,,TXT,\"v=spf1 -all\"\nhost,10.0.0.10\n"
	rows := parseImport("office.lan", nil, csvText)
	if len(rows) != 4 {
		t.Fatalf("header must be skipped: %+v", rows)
	}
	for _, r := range rows {
		if r.Status != "new" {
			t.Fatalf("%q: %s %s", r.Raw, r.Status, r.Note)
		}
	}
	if !strings.Contains(rows[0].Line, "300") || !strings.Contains(rows[1].Line, "MX") || !strings.Contains(rows[2].Line, "spf1") {
		t.Fatalf("%+v", rows)
	}
	zone := parseImport("office.lan", nil, "$TTL 600\nwww IN A 10.0.0.11\n")
	if len(zone) != 1 || zone[0].Status != "new" {
		t.Fatalf("zone files still read: %+v", zone)
	}
}

func TestDomainCSVRoundTrip(t *testing.T) {
	d := config.LocalDomain{Name: "office.lan", TTL: 600, Records: []config.LocalDomainHost{
		{Host: "", Type: "TXT", Value: `v=spf1 "x" -all`},
		{Host: "www", Type: "A", Value: "10.0.0.5", TTL: 60},
		{Host: "mail", Type: "MX", Priority: 10, Target: "mx.office.lan."},
		{Host: "off", Type: "A", Value: "10.0.0.6", Disabled: true},
		{Host: "=cmd", Type: "A", Value: "10.0.0.7"},
	}}
	w := httptest.NewRecorder()
	writeDomainCSV(w, d)
	body := w.Body.String()
	if !strings.HasPrefix(body, "name,ttl,type,data\n") || !strings.Contains(body, "'=cmd") || !strings.Contains(body, "\n@,") {
		t.Fatalf("%s", body)
	}
	rows := parseImport("office.lan", nil, strings.Replace(body, "'=cmd", "cmd", 1))
	n := 0
	for _, r := range rows {
		if r.Status == "new" {
			n++
		} else {
			t.Errorf("%q %s %s", r.Raw, r.Status, r.Note)
		}
	}
	if n != 4 {
		t.Fatalf("the disabled record is a comment, the others read back: %d\n%s", n, body)
	}
}
