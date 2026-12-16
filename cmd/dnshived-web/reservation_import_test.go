package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/config"
)

const pasteSample = "    10.20.30.31    ap-test-31    02:00:5e:00:00:31         \n" +
	"10.20.30.32\tap-test-32\t02:00:5e:00:00:32\n" +
	"\n# a comment\n" +
	"10.20.30.33    ap-test-33    02-00-5E-00-00-33   \n"

func TestResImportParsesPastedLines(t *testing.T) {
	g, err := resParseImport([]byte(pasteSample))
	if err != nil || len(g) != 1 || len(g[0].Rows) != 3 {
		t.Fatalf("groups %+v err %v", g, err)
	}
	r := g[0].Rows[2]
	if r.IP != "10.20.30.33" || r.Host != "ap-test-33" || normalizeMAC(r.MAC) != "02:00:5e:00:00:33" {
		t.Fatalf("row %+v", r)
	}
}

func TestResImportParsesCSVWithHeaderInAnyOrder(t *testing.T) {
	csv := "mac;hostname;ip;description\n02:00:5e:00:00:41;pr-1;10.20.30.41;front desk\n"
	g, err := resParseImport([]byte(csv))
	if err != nil || len(g[0].Rows) != 1 {
		t.Fatalf("%v %+v", err, g)
	}
	r := g[0].Rows[0]
	if r.IP != "10.20.30.41" || r.Host != "pr-1" || r.Descr != "front desk" || r.Line != 2 {
		t.Fatalf("row %+v", r)
	}
	g, err = resParseImport([]byte("ip,hostname,mac,client_id,names,lease_time,id\n10.20.30.42,pr-2,02:00:5e:00:00:42,01:02:00:5e:00:00:42,\"a.x, b.x\",1h,abc\n"))
	if err != nil || g[0].Rows[0].CID == "" || g[0].Rows[0].Names != "a.x, b.x" || g[0].Rows[0].Lease != "1h" {
		t.Fatalf("%v %+v", err, g)
	}
}

func TestResImportMACForms(t *testing.T) {
	for in, want := range map[string]string{
		"AA:BB:CC:DD:EE:FF": "aa:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-ff": "aa:bb:cc:dd:ee:ff",
		"aabb.ccdd.eeff": "aa:bb:cc:dd:ee:ff", "aabbccddeeff": "aa:bb:cc:dd:ee:ff",
		"aa:bb:cc:dd:ee": "", "aa:bb:cc:dd:ee:gg": "", "": "", "aa:bb:cc:dd:ee:ff:00": "",
	} {
		if got := normalizeMAC(in); got != want {
			t.Errorf("normalizeMAC(%q) = %q, want %q", in, got, want)
		}
	}
}

const pfXML = `<?xml version="1.0"?>
<pfsense><system><user><name>x</name><password>secret</password></user></system>
<dhcpd>
<lan><enable/><staticmap><mac>02:00:5e:00:00:51</mac><cid>pc-51</cid><ipaddr>10.20.30.51</ipaddr><hostname>pc-51</hostname><descr><![CDATA[Desk 51]]></descr></staticmap>
<staticmap><mac>02:00:5e:00:00:52</mac><ipaddr>10.20.30.52</ipaddr><hostname>pc-52</hostname></staticmap></lan>
<opt1><staticmap><mac>02:00:5e:00:00:61</mac><ipaddr>10.20.40.61</ipaddr><hostname>cam-61</hostname></staticmap></opt1>
<wan></wan>
</dhcpd></pfsense>`

func TestResImportReadsOnlyStaticMapsOfPfSense(t *testing.T) {
	g, err := resParseImport([]byte(pfXML))
	if err != nil || len(g) != 2 || g[0].Name != "lan" || len(g[0].Rows) != 2 || g[1].Name != "opt1" {
		t.Fatalf("%v %+v", err, g)
	}
	if g[0].Rows[0].Descr != "Desk 51" || g[0].Rows[0].CID != "pc-51" {
		t.Fatalf("row %+v", g[0].Rows[0])
	}
	if strings.Contains(string(mustJSON(t, g)), "secret") {
		t.Fatal("something outside the static mappings was kept")
	}
}

func TestResImportRefusesBrokenOrEmptyInput(t *testing.T) {
	for name, in := range map[string]string{
		"empty": "  \n", "xml without maps": "<pfsense><dhcpd><lan></lan></dhcpd></pfsense>",
		"broken xml": "<pfsense><dhcpd>", "other charset": `<?xml version="1.0" encoding="ISO-8859-1"?><a/>`,
		"too big": strings.Repeat("a", resImportMaxBytes+1),
	} {
		if _, err := resParseImport([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestResImportDoesNotExpandEntities(t *testing.T) {
	in := `<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "AAAAAAAAAAAAAAAAAAAAAAAAAAAA">]><pfsense><dhcpd><lan><staticmap><mac>02:00:5e:00:00:71</mac><ipaddr>10.20.30.71</ipaddr><hostname>&x;</hostname></staticmap></lan></dhcpd></pfsense>`
	if g, err := resParseImport([]byte(in)); err == nil && len(g) > 0 && strings.Contains(g[0].Rows[0].Host, "AAAA") {
		t.Fatal("a custom entity was expanded")
	}
}

func importTestCluster() config.Cluster {
	return config.Cluster{Scopes: map[string]config.ScopeConfig{
		"office": {VIP: "10.20.30.1/24", Gateway: "10.20.30.254", DHCPRange: [2]string{"10.20.30.100", "10.20.30.200"},
			Reservations: []config.Reservation{
				{MAC: "02:00:5e:00:00:01", IP: "10.20.30.10", Hostname: "old-1", ID: "id-1"},
				{MAC: "02:00:5e:00:00:02", IP: "10.20.30.11", Hostname: "same-2", ID: "id-2"},
			},
			DNSRecords: []config.DNSRecord{{Name: "dns-name.office.lan.", Type: "A", Value: "10.20.30.9"}}},
		"lab": {VIP: "10.20.40.1/24", Reservations: []config.Reservation{{MAC: "02:00:5e:00:00:99", IP: "10.20.40.9"}}},
	}}
}

func TestResImportChecks(t *testing.T) {
	rows := []resImportRow{
		{Line: 1, IP: "10.20.30.31", MAC: "02:00:5e:00:00:31", Host: "ap-31"},
		{Line: 2, IP: "10.20.30.31", MAC: "02:00:5e:00:00:32", Host: "ap-32"},
		{Line: 3, IP: "10.20.30.33", MAC: "02:00:5E:00:00:31", Host: "ap-33"},
		{Line: 4, IP: "10.20.31.34", MAC: "02:00:5e:00:00:34"},
		{Line: 5, IP: "10.20.30.35", MAC: "02:00:5e:00:00:35", Host: "old-1"},
		{Line: 6, IP: "10.20.30.10", MAC: "02:00:5e:00:00:36"},
		{Line: 7, IP: "10.20.30.37", MAC: "not-a-mac"},
		{Line: 8, IP: "10.20.30.150", MAC: "02:00:5e:00:00:38"},
		{Line: 9, IP: "10.20.30.254", MAC: "02:00:5e:00:00:39"},
		{Line: 10, IP: "10.20.30.1", MAC: "02:00:5e:00:00:40"},
		{Line: 11, IP: "10.20.30.255", MAC: "02:00:5e:00:00:41"},
		{Line: 12, IP: "10.20.30.45", MAC: "02:00:5e:00:00:99", Host: "dns-name"},
		{Line: 13, IP: "10.20.30.46", MAC: "02:00:5e:00:00:46", Host: "bad name!"},
		{Line: 14, IP: "10.20.30.11", MAC: "02:00:5e:00:00:02", Host: "same-2"},
		{Line: 15, IP: "10.20.30.47", MAC: "02:00:5e:00:00:01", Host: "moved"},
		{Line: 16, IP: "", MAC: "02:00:5e:00:00:48"},
		{Line: 17, IP: "10.20.30.49", MAC: "02:00:5e:00:00:49", CID: "pc-49"},
	}
	got := resCheckImport(importTestCluster(), "office", rows)
	want := map[int]resImportStatus{1: resOK, 2: resErr, 3: resErr, 4: resErr, 5: resWarn, 6: resErr, 7: resErr, 8: resWarn,
		9: resErr, 10: resErr, 11: resErr, 12: resWarn, 13: resWarn, 14: resSame, 15: resExists, 16: resErr, 17: resWarn}
	for _, g := range got {
		if g.Status != want[g.Line] {
			t.Errorf("line %d: %s (%s), want %s", g.Line, g.Status, g.Note(), want[g.Line])
		}
		if g.Status != resOK && g.Note() == "" {
			t.Errorf("line %d has no reason", g.Line)
		}
	}
	if got[11].Res.Hostname != "" || got[12].Res.Hostname != "" || got[4].Res.Hostname != "" {
		t.Errorf("a refused name was kept: %q %q %q", got[11].Res.Hostname, got[12].Res.Hostname, got[4].Res.Hostname)
	}
	if !strings.Contains(got[11].Note(), "also reserved in scope lab") {
		t.Errorf("no other-scope note: %s", got[11].Note())
	}
	if got[14].Res.ID != "id-1" || got[14].Res.IP != "10.20.30.47" {
		t.Errorf("replace lost the id: %+v", got[14].Res)
	}
}

func TestResImportApplyOnlyTakesTickedRows(t *testing.T) {
	c := importTestCluster()
	rows := []resImportRow{
		{Line: 1, IP: "10.20.30.31", MAC: "02:00:5e:00:00:31", Host: "ap-31"},
		{Line: 2, IP: "10.20.30.32", MAC: "02:00:5e:00:00:32"},
		{Line: 3, IP: "10.20.30.47", MAC: "02:00:5e:00:00:01", Host: "moved"},
		{Line: 4, IP: "10.20.31.1", MAC: "02:00:5e:00:00:34"},
	}
	n := 0
	next, added, left := resApplyImport(c.Scopes["office"], resCheckImport(c, "office", rows), map[int]bool{0: true, 2: true, 3: true}, func() string { n++; return "new-" + string(rune('0'+n)) })
	if added != 2 || len(next.Reservations) != 3 {
		t.Fatalf("added %d, reservations %+v", added, next.Reservations)
	}
	if len(c.Scopes["office"].Reservations) != 2 {
		t.Fatal("the configuration passed in was changed")
	}
	if len(left) != 2 {
		t.Fatalf("left %v", left)
	}
	var moved config.Reservation
	for _, r := range next.Reservations {
		if r.MAC == "02:00:5e:00:00:01" {
			moved = r
		}
	}
	if moved.IP != "10.20.30.47" || moved.ID != "id-1" {
		t.Fatalf("replaced %+v", moved)
	}
}

func TestResImportPagesRender(t *testing.T) {
	c := importTestCluster()
	rows := resCheckImport(c, "office", []resImportRow{{Line: 1, IP: "10.20.30.31", MAC: "02:00:5e:00:00:31", Host: "<b>x</b>", Descr: "\"q\""}, {Line: 2, IP: "x", MAC: "y"}})
	js, _ := json.Marshal([]resImportRow{{Line: 1, IP: "10.20.30.31"}})
	for name, run := range map[string]func(*httptest.ResponseRecorder){
		"form": func(w *httptest.ResponseRecorder) {
			renderTemplate(w, resImportFormTmpl, resImportFormData{Scope: "office", Scopes: []string{"office", "lab"}, Error: "<i>"}, "t")
		},
		"pick": func(w *httptest.ResponseRecorder) {
			renderTemplate(w, resImportPickTmpl, resImportPickData{Scope: "office", Target: "lab", Groups: []resImportPickGroup{{Name: "lan", Count: 1, RowsJSON: string(js)}}}, "t")
		},
		"preview": func(w *httptest.ResponseRecorder) {
			renderTemplate(w, resImportPreviewTmpl, resImportPreviewData{Scope: "office", RowsJSON: string(js), Rows: rows, Ready: 1, Refused: 1}, "t")
		},
	} {
		w := httptest.NewRecorder()
		run(w)
		b := w.Body.String()
		if !strings.Contains(b, "</section>") || strings.Contains(b, "<b>x</b>") || strings.Contains(b, "<i>") {
			t.Errorf("%s page broken or unescaped:\n%s", name, b)
		}
	}
}

func TestResImportFormRowsRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := []resImportRow{{Line: 3, IP: "10.20.30.31", MAC: "02:00:5e:00:00:31", Host: "a\"b", Descr: "x<y"}}
	if err := json.NewEncoder(&buf).Encode(in); err != nil {
		t.Fatal(err)
	}
	var out []resImportRow
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil || out[0] != in[0] {
		t.Fatalf("%v %+v", err, out)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestResImportKeepsDescription(t *testing.T) {
	c := importTestCluster()
	got := resCheckImport(c, "office", []resImportRow{
		{Line: 1, IP: "10.20.30.31", MAC: "02:00:5e:00:00:31", Descr: "  Front desk\x07 printer "},
		{Line: 2, IP: "10.20.30.32", MAC: "02:00:5e:00:00:32", Descr: strings.Repeat("x", 300)},
		{Line: 3, IP: "10.20.30.10", MAC: "02:00:5e:00:00:01", Host: "old-1", Descr: "now with a note"},
	})
	if got[0].Res.Description != "Front desk printer" || len([]rune(got[1].Res.Description)) != config.MaxReservationDescription {
		t.Fatalf("%q / %d", got[0].Res.Description, len(got[1].Res.Description))
	}
	if got[2].Status != resExists || got[2].Res.ID != "id-1" {
		t.Fatalf("a changed description must count as a change: %+v", got[2])
	}
}

func TestResImportWarnsAboutAWrongNetwork(t *testing.T) {
	c := importTestCluster()
	rows := resCheckImport(c, "lab", []resImportRow{
		{Line: 1, IP: "10.20.30.31", MAC: "02:00:5e:00:00:31"},
		{Line: 2, IP: "10.20.30.32", MAC: "02:00:5e:00:00:32"},
		{Line: 3, IP: "10.20.40.33", MAC: "02:00:5e:00:00:33"},
	})
	if !rows[0].Outside || !rows[1].Outside || rows[2].Outside {
		t.Fatalf("outside flags: %v %v %v", rows[0].Outside, rows[1].Outside, rows[2].Outside)
	}
	if got := resSuggestScopes(c, "lab", rows); len(got) != 1 || got[0] != "office" {
		t.Fatalf("suggest %v", got)
	}
	if got := resSuggestScopes(c, "office", resCheckImport(c, "office", []resImportRow{{Line: 1, IP: "10.20.30.31", MAC: "02:00:5e:00:00:31"}})); len(got) != 0 {
		t.Fatalf("a matching scope must not be warned about: %v", got)
	}
	js, _ := json.Marshal([]resImportRow{{Line: 1}})
	w := httptest.NewRecorder()
	renderTemplate(w, resImportPreviewTmpl, resImportPreviewData{Scope: "lab", Net: "10.20.40.0/24", RowsJSON: string(js), Rows: rows, Outside: 2, Suggest: []string{"office"}}, "t")
	if b := w.Body.String(); !strings.Contains(b, "outside the network 10.20.40.0/24") || !strings.Contains(b, "Check against office") {
		t.Fatalf("no warning: %s", b)
	}
}

func TestResImportAnIPWithTwelveDigitsIsNotAMAC(t *testing.T) {
	for _, ip := range []string{"192.168.120.130", "172.100.100.100", "192.168.100.100"} {
		if normalizeMAC(ip) != "" || looksLikeMAC(ip) {
			t.Errorf("%s was taken for a MAC", ip)
		}
	}
	if normalizeMAC("0200.5e10.2030") != "02:00:5e:10:20:30" {
		t.Error("the dotted Cisco form must still work")
	}
	in := "    192.168.120.130        02:00:5e:10:20:30         \n192.168.120.141    host-02    02:00:5e:10:20:31    host-02 old store     \n"
	rows, err := parseResImportText(in)
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	if rows[0].IP != "192.168.120.130" || rows[0].MAC != "02:00:5e:10:20:30" || rows[0].Host != "" {
		t.Fatalf("%+v", rows[0])
	}
	if rows[1].IP != "192.168.120.141" || rows[1].Host != "host-02" || rows[1].MAC != "02:00:5e:10:20:31" || rows[1].Descr != "host-02 old store" {
		t.Fatalf("%+v", rows[1])
	}
}

func TestResImportLeaseTimeAndNamesCountAsAChange(t *testing.T) {
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {VIP: "10.20.30.1/24", Reservations: []config.Reservation{
		{MAC: "02:00:5e:00:00:01", IP: "10.20.30.10", Hostname: "pc-1", ID: "id-1", LeaseTime: "1h", Names: []string{"B.example", "a.example"}},
	}}}}
	row := resImportRow{Line: 1, IP: "10.20.30.10", MAC: "02:00:5e:00:00:01", Host: "pc-1"}
	tests := []struct {
		name, lease, names string
		want               resImportStatus
	}{
		{"nothing given", "", "", resSame},
		{"same lease", "1h", "", resSame},
		{"same names in another order and case", "", "a.example b.example", resSame},
		{"other lease", "12h", "", resExists},
		{"other names", "", "a.example c.example", resExists},
		{"a name fewer", "", "a.example", resExists},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := row
			in.Lease, in.Names = tt.lease, tt.names
			got := resCheckImport(c, "office", []resImportRow{in})[0]
			if got.Status != tt.want {
				t.Fatalf("%s (%s), want %s", got.Status, got.Note(), tt.want)
			}
		})
	}
}

func TestResImportCommentBeforeXMLOrJSON(t *testing.T) {
	tests := []struct{ name, in string }{
		{"pfSense XML", "# ---------- an example\n\n<pfsense><dhcpd><lan><staticmap><mac>02:00:5e:00:00:01</mac><ipaddr>192.168.58.11</ipaddr></staticmap></lan></dhcpd></pfsense>"},
		{"Kea JSON", "# an example\n# second line\n{\"Dhcp4\":{\"subnet4\":[{\"reservations\":[{\"hw-address\":\"02:00:5e:00:00:01\",\"ip-address\":\"192.168.58.11\"}]}]}}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			groups, err := resParseImport([]byte(tt.in))
			if err != nil || len(groups) != 1 || len(groups[0].Rows) != 1 || groups[0].Rows[0].IP != "192.168.58.11" {
				t.Fatalf("%+v %v", groups, err)
			}
		})
	}
}
