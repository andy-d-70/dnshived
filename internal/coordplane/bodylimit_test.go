// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package coordplane

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandleRelayLimitsTheBody(t *testing.T) {
	old := maxRelayBytes
	maxRelayBytes = 64 << 10
	t.Cleanup(func() { maxRelayBytes = old })
	s := &Server{psk: []byte("test-psk"), nonce: map[string]int64{}}
	body := strings.NewReader(`{"node_id":"` + strings.Repeat("x", 4<<20) + `"}`)
	rec := httptest.NewRecorder()
	s.handleRelay(rec, httptest.NewRequest(http.MethodPost, "/api/v1/coord/config/relay", body))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	if read := int(body.Size()) - body.Len(); read > 256<<10 {
		t.Fatalf("read %d bytes of an oversized request", read)
	}
}
