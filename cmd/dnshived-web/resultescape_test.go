// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/webauth"
)

func TestResultPagesEscapeTheBackLink(t *testing.T) {
	const evil = `/scopes/"><script>alert(1)</script>`
	for name, render := range map[string]func(w *httptest.ResponseRecorder){
		"staged": func(w *httptest.ResponseRecorder) {
			pushCandidateAndRenderResult(w, &WebConfig{}, configPushPayload{}, webauth.User{}, evil, "back")
		},
		"saved": func(w *httptest.ResponseRecorder) {
			pushConfigAndRenderResult(w, &WebConfig{}, configPushPayload{}, webauth.User{}, evil, "back", nil)
		},
	} {
		rec := httptest.NewRecorder()
		render(rec)
		body := rec.Body.String()
		if strings.Contains(body, "<script>alert(1)") || !strings.Contains(body, "&#34;&gt;&lt;script&gt;") {
			t.Errorf("%s: back link not escaped", name)
		}
	}
}
