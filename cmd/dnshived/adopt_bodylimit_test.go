// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootstrapAdoptHandlerLimitsTheBody(t *testing.T) {
	old := maxAdoptBytes
	maxAdoptBytes = 64 << 10
	t.Cleanup(func() { maxAdoptBytes = old })
	h := bootstrapAdoptHandler("code", filepath.Join(t.TempDir(), "cluster.json"))
	body := strings.NewReader(`{"code":"` + strings.Repeat("x", 4<<20) + `"}`)
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/", body))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	if read := int(body.Size()) - body.Len(); read > 256<<10 {
		t.Fatalf("read %d bytes of an oversized request", read)
	}
}
