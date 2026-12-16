// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/webauth"
)

func TestShelfActionsSendWhatWasReadAndKeepTheScopes(t *testing.T) {
	const onShelf, inScope = "02:00:5e:00:00:01", "02:00:5e:00:00:02"
	live := func() config.Cluster {
		return config.Cluster{
			BackupPassword: "test-only",
			Scopes: map[string]config.ScopeConfig{
				"a": {Parent: "ens19", VLANID: 10, VIP: "10.1.0.1/24", Reservations: []config.Reservation{{ID: "r2", MAC: inScope, IP: "10.1.0.20"}}},
				"b": {Parent: "ens19", VLANID: 20, VIP: "10.2.0.1/24"},
			},
			ReservationShelf: []config.Reservation{{ID: "r1", MAC: onShelf, IP: "10.9.0.10"}},
		}
	}
	rows, err := json.Marshal([]resImportRow{{Line: 1, IP: "10.9.0.30", MAC: "02:00:5e:00:00:03", Host: "host-03"}})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		handler   func(*configRef) http.HandlerFunc
		scope     string
		form      url.Values
		wantShelf []string
	}{
		{"import onto the shelf", handleResImportStage, "", url.Values{"shelf": {"1"}, "rows": {string(rows)}, "take": {"0"}}, []string{onShelf, "02:00:5e:00:00:03"}},
		{"shelve from a scope", handleReservationsBulk, "a", url.Values{"action": {"shelve"}, "name": {"10.1.0.20"}}, []string{onShelf, inScope}},
		{"delete from the shelf", handleShelfAction, "", url.Values{"action": {"delete"}, "name": {onShelf}}, nil},
		{"copy to a scope", handleShelfStage, "", url.Values{"dest": {"b"}, "key": {onShelf}, "take": {"0:0"}, "ip_0_0": {"10.2.0.50"}}, []string{onShelf}},
		{"move to a scope", handleShelfStage, "", url.Values{"dest": {"b"}, "key": {onShelf}, "take": {"0:0"}, "ip_0_0": {"10.2.0.50"}, "remove": {"1"}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, pushed := fakeCore(t, live())
			cfg := &WebConfig{Nodes: []NodeConfig{{Name: "core-1", Addr: addr}}}
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(context.WithValue(req.Context(), userContextKey{}, webauth.User{Name: "tester"}))
			req.SetPathValue("name", tt.scope)
			rec := httptest.NewRecorder()
			tt.handler(newConfigRef(cfg))(rec, req)
			if rec.Code >= 400 {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			p := pushed()

			var got, want bytes.Buffer
			if err := json.Compact(&got, p.Base); err != nil {
				t.Fatal(err)
			}
			if err := json.Compact(&want, replicatedBase(live())); err != nil {
				t.Fatal(err)
			}
			if got.String() != want.String() {
				t.Errorf("base is not the configuration as read\n got %s\nwant %s", got.String(), want.String())
			}
			if names := slices.Sorted(maps.Keys(p.Scopes)); !slices.Equal(names, []string{"a", "b"}) {
				t.Errorf("scopes sent: %v, want a and b", names)
			}
			var shelf []string
			if p.ReservationShelf != nil {
				for _, r := range *p.ReservationShelf {
					shelf = append(shelf, strings.ToLower(r.MAC))
				}
			}
			if !slices.Equal(shelf, tt.wantShelf) {
				t.Errorf("shelf sent: %v, want %v", shelf, tt.wantShelf)
			}
		})
	}
}

func TestShelfPageLoadsSelectionAndListScripts(t *testing.T) {
	c := config.Cluster{ReservationShelf: []config.Reservation{{MAC: "02:00:5e:00:00:01", IP: "10.9.0.10"}}}
	w := httptest.NewRecorder()
	renderTemplate(w, shelfPageTmpl, shelfPageData{Entries: shelfEntries(c), Scopes: []string{"a"}}, "shelf")
	for _, want := range []string{"window.dhSelection", "window.dhLists", `id="all-shelf"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the shelf page has no %s", want)
		}
	}
}

func TestEditableConfigWithoutScopesStillSendsScopes(t *testing.T) {
	addr, _ := fakeCore(t, config.Cluster{})
	c, _, _, err := currentEditableConfig([]NodeConfig{{Name: "core-1", Addr: addr}})
	if err != nil {
		t.Fatal(err)
	}
	p := clusterPushPayloadFrom(c)
	p.Scopes = c.Scopes
	if p.Scopes == nil {
		t.Fatal("a configuration without scopes would be sent as a request without a scopes field")
	}
}
