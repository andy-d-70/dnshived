// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/agent"
	"dnshived/internal/config"
	"dnshived/internal/webauth"
)

func TestSupportFile(t *testing.T) {
	const psk = "0123456789abcdef0123456789abcdef"
	cluster := &config.Cluster{
		PSK: psk, BackupPassword: "Hunter-Secret84Xq", OwnServers: true,
		APITokens:        []config.APIToken{{Name: "a", Token: "tok-abcdef", Role: "admin"}},
		LocalDomains:     []config.LocalDomain{{Name: "office.example"}},
		Scopes:           map[string]config.ScopeConfig{"warehouse": {VLANID: 9, VIP: "192.0.2.254/24"}},
		GlobalDNSRecords: []config.DNSRecord{{Name: "printer-lobby", Type: "A", Value: "192.0.2.7"}},
	}
	lines := []string{
		"2026-12-14T10:00:00+0000 myhost dnshived[1]: [AGENT] scope warehouse up on ens19.9 as DNSHIVED_warehouse, vip 192.0.2.254",
		"2026-12-14T10:00:01+0000 myhost dnshived[1]: lease 192.0.2.33 to 02:00:5e:10:20:30 hostname=annas-laptop",
		"2026-12-14T10:00:02+0000 myhost dnshived[1]: join code ABCD-1234 is waiting",
		"2026-12-14T10:00:03+0000 myhost dnshived[1]: key " + psk + " and tok-abcdef for printer-lobby.office.example by carol@office.example",
		"2026-12-14T10:00:04+0000 myhost dnshived[1]: peer [2001:db8::7]:9443 answered carla",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v any
		switch {
		case r.URL.Path == "/api/v1/status":
			v = map[string]any{"version": "0.9.8.12", "role": "core-1", "serving": []string{"warehouse"},
				"plane_warnings": []string{"warehouse: address 192.0.2.254 missing"}}
		case r.URL.Path == "/api/v1/daemons":
			v = map[string]any{"daemons": []map[string]any{{"unit": "dnshived.service"}, {"unit": "dhcp-relay: warehouse"}}}
		case strings.HasPrefix(r.URL.Path, "/api/v1/daemon-log/dnshived.service"):
			v = map[string]any{"lines": lines}
		default:
			v = map[string]any{"lines": []string{}}
		}
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	nodes := []NodeConfig{{Name: "core-1", Addr: strings.TrimPrefix(srv.URL, "http://"), AdminToken: "admin-token-1"}}

	read := func(c *config.Cluster) map[string]string {
		var b bytes.Buffer
		if err := buildSupportFile(&b, nodes, c, []webauth.User{{Name: "carla"}}); err != nil {
			t.Fatal(err)
		}
		z, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range z.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(rc)
			if err != nil {
				t.Fatal(err)
			}
			_ = rc.Close()
			out[f.Name] = string(body)
		}
		return out
	}

	files := read(cluster)
	all := ""
	for name, body := range files {
		if name != "README.txt" {
			all += body
		}
	}
	for _, leak := range []string{"warehouse", "192.0.2.", "2001:db8", "02:00:5e", "annas-laptop", "ABCD-1234", psk,
		"tok-abcdef", "Hunter", "printer-lobby", "office.example", "carol", "carla", "myhost", "serving"} {
		if strings.Contains(all, leak) {
			t.Errorf("the support file contains %q:\n%s", leak, all)
		}
	}
	log := files["core-1/logs/dnshived.log"]
	for _, want := range []string{"scope scope-1 up on ens19.9 as DNSHIVED_scope-1", "2026-12-14T10:00:00+0000 core-1 dnshived[1]:", "[line removed"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}

	if files := read(nil); files["core-1/logs/dnshived.log"] != "" || !strings.Contains(files["README.txt"], "left out") {
		t.Error("without the configuration the logs must stay out")
	}
}

func TestSupportUnitsAreTheReadableOnes(t *testing.T) {
	if len(supportUnits) != len(agent.AllowedJournalUnits) {
		t.Errorf("%d units collected, %d readable", len(supportUnits), len(agent.AllowedJournalUnits))
	}
	for _, u := range supportUnits {
		if !agent.AllowedJournalUnits[u] {
			t.Errorf("%s cannot be read", u)
		}
	}
}
