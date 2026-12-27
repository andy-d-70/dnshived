// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/webauth"
)

func shelfCore(t *testing.T, rows *shelfRows, writeStatus int, left []string, wrote *[]string) []NodeConfig {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/shelf":
			if rows == nil {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rows)
		case "/api/v1/shelf/import":
			b, _ := io.ReadAll(r.Body)
			*wrote = append(*wrote, string(b))
			w.WriteHeader(writeStatus)
			_ = json.NewEncoder(w).Encode(map[string]any{"added": 1, "left": left})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return []NodeConfig{{Name: "core-1", Addr: strings.TrimPrefix(srv.URL, "http://")}}
}

func TestShelveNow_TheDeviceListIsWrittenBeforeAnythingLeavesTheScope(t *testing.T) {
	a := config.Reservation{MAC: "02:00:00:00:00:01", IP: "10.0.0.11", Hostname: "a"}
	b := config.Reservation{MAC: "02:00:00:00:00:02", IP: "10.0.0.12", Hostname: "b"}
	c := config.Cluster{Scopes: map[string]config.ScopeConfig{"office": {Reservations: []config.Reservation{a, b}}}}
	moved := &shelfRows{Moved: true}
	ips := []string{a.IP, b.IP}
	var wrote []string

	t.Run("refused write stages nothing", func(t *testing.T) {
		if _, _, _, err := shelveNow(shelfCore(t, moved, http.StatusServiceUnavailable, nil, &wrote), "ann", c, "office", ips); err == nil {
			t.Fatal("must fail")
		}
	})
	t.Run("what the shelf did not take stays", func(t *testing.T) {
		next, n, left, err := shelveNow(shelfCore(t, moved, http.StatusOK, []string{a.MAC + ": changed"}, &wrote), "ann", c, "office", ips)
		kept := next.Scopes["office"].Reservations
		if err != nil || n != 1 || len(left) != 1 || len(kept) != 1 || kept[0].MAC != a.MAC || len(next.ReservationShelf) != 0 {
			t.Fatalf("%d %v kept %v: %v", n, left, kept, err)
		}
		if len(c.Scopes["office"].Reservations) != 2 {
			t.Fatal("the input changed")
		}
	})
	t.Run("an older core keeps the shelf in the configuration", func(t *testing.T) {
		wrote = nil
		next, n, _, err := shelveNow(shelfCore(t, nil, http.StatusOK, nil, &wrote), "ann", c, "office", ips)
		if err != nil || n != 2 || len(next.ReservationShelf) != 2 || len(wrote) != 0 {
			t.Fatalf("%d %v %v", n, next.ReservationShelf, err)
		}
	})
}

func TestShelfStage_AMoveOnlyMarksTheDevice(t *testing.T) {
	entry := config.Reservation{ID: "r1", MAC: "02:00:00:00:00:01", IP: "10.9.0.10"}
	live := config.Cluster{Scopes: map[string]config.ScopeConfig{"b": {Parent: "ens19", VLANID: 20, VIP: "10.2.0.1/24"}}}
	var staged, wrote string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/v1/shelf":
			_ = json.NewEncoder(w).Encode(shelfRows{Moved: true, Entries: []config.Reservation{entry}})
		case r.URL.Path == "/api/v1/shelf/import":
			wrote = string(body)
			_, _ = w.Write([]byte(`{"added":1}`))
		case r.URL.Path == "/api/v1/config":
			_ = json.NewEncoder(w).Encode(live)
		case r.URL.Path == "/api/v1/candidate" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"exists":false}`))
		case r.URL.Path == "/api/v1/candidate":
			staged = string(body)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := &WebConfig{Nodes: []NodeConfig{{Name: "core-1", Addr: strings.TrimPrefix(srv.URL, "http://")}}}
	form := url.Values{"dest": {"b"}, "key": {entry.MAC}, "take": {"0:0"}, "ip_0_0": {"10.2.0.50"}, "remove": {"1"}}
	req := httptest.NewRequest(http.MethodPost, "/shelf/stage", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), userContextKey{}, webauth.User{Name: "tester"}))
	rec := httptest.NewRecorder()
	handleShelfStage(newConfigRef(cfg))(rec, req)
	if rec.Code >= 400 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(wrote, `"leaving"`) || strings.Contains(wrote, `"removes"`) {
		t.Errorf("shelf write: %s", wrote)
	}
	var p configPushPayload
	if err := json.Unmarshal([]byte(staged), &p); err != nil {
		t.Fatal(err)
	}
	if p.ReservationShelf == nil || len(*p.ReservationShelf) != 0 {
		t.Errorf("the staged change must not carry the shelf: %v", p.ReservationShelf)
	}
	if got := p.Scopes["b"].Reservations; len(got) != 1 || got[0].IP != "10.2.0.50" {
		t.Errorf("staged reservations %v", got)
	}
}

func TestStageOnlyShelfChanges(t *testing.T) {
	same := config.Reservation{MAC: "00:00:5e:00:53:01", IP: "192.0.2.11", Hostname: "a"}
	edited := config.Reservation{MAC: "00:00:5e:00:53:02", IP: "192.0.2.12", Hostname: "b"}
	gone := config.Reservation{MAC: "00:00:5e:00:53:03", IP: "192.0.2.13", Hostname: "c"}
	old := edited
	old.Hostname = "b-before"
	upper := same
	upper.MAC = strings.ToUpper(upper.MAC)
	for name, tc := range map[string]struct {
		rows *shelfRows
		want int
	}{
		"rows: only missing and differing": {&shelfRows{Moved: true, Entries: []config.Reservation{same, edited}}, 2},
		"shelf still in the configuration": {&shelfRows{}, 3},
		"older core":                       {nil, 3},
	} {
		var wrote []string
		list := []config.Reservation{upper, old, gone}
		p := configPushPayload{ReservationShelf: &list}
		if err := stageOnlyShelfChanges(shelfCore(t, tc.rows, http.StatusOK, nil, &wrote), &p); err != nil {
			t.Fatal(name, err)
		}
		if len(*p.ReservationShelf) != tc.want {
			t.Errorf("%s: staged %v, want %d", name, *p.ReservationShelf, tc.want)
		}
	}
}
