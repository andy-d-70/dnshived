// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"dnshived/internal/auth"
	"dnshived/internal/config"
)

// The lease store's peer routes must pass the API token middleware: the peers authenticate with the store's own
// token. Without this the cores reject each other's votes and the store never elects a leader.
func TestLeaseStoreRoutesPassTheAPIMiddleware(t *testing.T) {
	h := auth.New([]config.APIToken{{Name: "op", Token: "admin-tok", Role: "admin"}}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, path := range []string{leaseReplPrefix + "/vote", leaseReplPrefix + "/append", leaseReplPrefix + "/snapshot", leaseProposePath} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, nil))
		if rr.Code != http.StatusOK {
			t.Errorf("%s: status %d", path, rr.Code)
		}
	}
}
