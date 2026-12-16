// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package leasesync

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandleLimitsTheBody(t *testing.T) {
	h := NewHandler()
	h.SetTrustedHosts([]string{"192.0.2.1"})
	body := strings.NewReader(`{"action":"upsert","mac":"x","hostname":"` + strings.Repeat("x", 4<<20) + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/leasesync", body)
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	h.handle(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	if read := int(body.Size()) - body.Len(); read > 256<<10 {
		t.Fatalf("read %d bytes of an oversized request", read)
	}
}
