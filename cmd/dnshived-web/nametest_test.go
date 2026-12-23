// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestJudgeName(t *testing.T) {
	t.Parallel()
	a := nameTestItem{Name: "printer.lan", Type: "A", want: "192.0.2.10"}
	tests := []struct {
		name, state string
		item        nameTestItem
		answer      nameTestAnswer
	}{
		{"match among several", "ok", a, nameTestAnswer{Answered: true, Data: []string{"192.0.2.9", "192.0.2.10"}}},
		{"other address", "other", a, nameTestAnswer{Answered: true, Data: []string{"192.0.2.9"}}},
		{"unknown name", "none", a, nameTestAnswer{Answered: true, RCode: 3}},
		{"no record", "none", a, nameTestAnswer{Answered: true}},
		{"no reply", "err", a, nameTestAnswer{}},
		{"not asked", "err", a, nameTestAnswer{Error: "unsupported query type"}},
		{"no expectation for other types", "ok", nameTestItem{Name: "lan", Type: "MX", want: "10 mail"}, nameTestAnswer{Answered: true, Data: []string{"10 mail.lan."}}},
		{"ipv6 spelling", "ok", nameTestItem{Name: "h.lan", Type: "AAAA", want: "2001:DB8:0::1"}, nameTestAnswer{Answered: true, Data: []string{"2001:db8::1"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := judgeName(tt.item, tt.answer); got.State != tt.state {
				t.Errorf("state = %q (%s), want %q", got.State, got.Text, tt.state)
			}
		})
	}
}

func TestParseNameTests(t *testing.T) {
	t.Parallel()
	got, err := parseNameTests([]string{"a.lan|A|192.0.2.1", "b.lan|TXT|x|y", "c|A"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].want != "192.0.2.1" || got[1].want != "x|y" || got[2].Name != "c" || got[2].want != "" {
		t.Errorf("parsed %+v", got)
	}
	for _, bad := range [][]string{nil, {"|A"}, {"a.lan"}, {strings.Repeat("a", 254) + "|A"}, make([]string, nameTestMax+1)} {
		if _, err := parseNameTests(bad); err == nil {
			t.Errorf("parseNameTests(%.40q) accepted", bad)
		}
	}
}

func TestHandleNameTest(t *testing.T) {
	old := nameTestCall
	t.Cleanup(func() { nameTestCall = old })
	nameTestCall = func(_ NodeConfig, scope string, items []nameTestItem) (nameTestReply, error) {
		return nameTestReply{Scope: scope, Server: "192.0.2.254", Results: []nameTestAnswer{{Answered: true, Data: []string{"192.0.2.10"}}}}, nil
	}
	post := func(cfg *WebConfig) *httptest.ResponseRecorder {
		body := url.Values{"scope": {"office"}, "t": {"printer.lan|A|192.0.2.10"}}.Encode()
		r := httptest.NewRequest(http.MethodPost, "/names/test", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handleNameTest(newConfigRef(cfg))(w, r)
		return w
	}
	if w := post(&WebConfig{}); w.Code != http.StatusConflict {
		t.Errorf("without a probe host: status %d", w.Code)
	}
	w := post(&WebConfig{ProbeHosts: []NodeConfig{{Name: "probe"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"ok"`) {
		t.Errorf("status %d body %s", w.Code, w.Body.String())
	}
}

func TestDomRowFQDN(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		host, want string
		virtual    bool
	}{{"@", "lan", false}, {"printer", "printer.lan", false}, {"*.x", "", false}, {"pc.other", "pc.other", true}} {
		if got := domRowFQDN(tt.host, "lan", tt.virtual); got != tt.want {
			t.Errorf("domRowFQDN(%q, virtual %v) = %q, want %q", tt.host, tt.virtual, got, tt.want)
		}
	}
}
