// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestErrorPages(t *testing.T) {
	plain := func(code int, msg string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { http.Error(w, msg, code) }
	}
	typed := func(code int, ct, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	nav := map[string]string{"Sec-Fetch-Dest": "document"}
	tests := []struct {
		name     string
		headers  map[string]string
		handler  http.HandlerFunc
		code     int
		wantPage bool
		want     string
	}{
		{"conflict in a browser", nav, plain(409, "nothing to do here"), 409, true, "nothing to do here"},
		{"older browser", map[string]string{"Accept": "text/html,*/*"}, plain(400, "bad form"), 400, true, "bad form"},
		{"server error", nav, plain(502, "no core answered"), 502, true, "Something went wrong"},
		{"message is escaped", nav, plain(400, "<script>x()</script>"), 400, true, "&lt;script&gt;x()&lt;/script&gt;"},
		{"script request", map[string]string{"Sec-Fetch-Dest": "empty", "Accept": "text/html"}, plain(409, "plain"), 409, false, "plain\n"},
		{"api client", nil, plain(403, "plain"), 403, false, "plain\n"},
		{"json", nav, typed(409, "application/json", `{"error":"x"}`), 409, false, `{"error":"x"}`},
		{"own html error", nav, typed(422, "text/html", "<b>own</b>"), 422, false, "<b>own</b>"},
		{"401 untouched", nav, plain(401, "login"), 401, false, "login\n"},
		{"success", nav, typed(200, "text/plain", "fine"), 200, false, "fine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/x", nil)
			for k, v := range tt.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			withErrorPages(tt.handler).ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != tt.code {
				t.Fatalf("status %d, want %d", w.Code, tt.code)
			}
			if !tt.wantPage {
				if body != tt.want {
					t.Fatalf("body %q, want %q", body, tt.want)
				}
				return
			}
			for _, part := range []string{"<nav", "history.back()", tt.want} {
				if !strings.Contains(body, part) {
					t.Errorf("page has no %q", part)
				}
			}
			if strings.Contains(body, "<script>x()") {
				t.Error("message is not escaped")
			}
		})
	}
}
