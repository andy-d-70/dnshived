// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBootstrapStatusFromCandidate_RedirectMeansMember(t *testing.T) {
	followed := false
	vip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed = true }))
	defer vip.Close()
	member := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, vip.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer member.Close()
	_, err := bootstrapStatusFromCandidate(strings.TrimPrefix(member.URL, "http://"))
	if err == nil || !strings.Contains(err.Error(), "already a cluster member") {
		t.Fatalf("err = %v, want the member explanation", err)
	}
	if followed {
		t.Error("the request followed the redirect away from the candidate")
	}
}
