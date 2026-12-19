// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/backup"
)

func TestRestoreLeasesOnNode_ReportsOutcome(t *testing.T) {
	answer := func(code int, body string) NodeConfig {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return NodeConfig{Addr: strings.TrimPrefix(srv.URL, "http://")}
	}
	leases := []backup.LeaseEntry{{MAC: "00:00:00:00:00:0a", IP: "10.0.10.100"}}
	ans, err := restoreLeasesOnNode(answer(200, `{"applied":0,"lease_store":{"conflicts":2,"no_scope":1}}`), backup.LeaseData{Leases: leases})
	if err != nil || ans.LeaseStore.Conflicts != 2 || ans.LeaseStore.NoScope != 1 {
		t.Fatalf("%+v %v", ans, err)
	}
	if _, err := restoreLeasesOnNode(answer(200, `{"applied":1}`), backup.LeaseData{Leases: leases}); err != nil {
		t.Fatalf("an older core's answer: %v", err)
	}
	if _, err := restoreLeasesOnNode(answer(503, `{"error":"leases not restored: no leader"}`), backup.LeaseData{Leases: leases}); err == nil || !strings.Contains(err.Error(), "no leader") {
		t.Fatalf("err = %v", err)
	}
}
