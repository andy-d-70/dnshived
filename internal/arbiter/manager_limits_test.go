// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package arbiter

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type countingReader struct {
	r    *strings.Reader
	read int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

func TestTokenEndpointsLimitTheBody(t *testing.T) {
	m := New([]byte("test-psk"), func() bool { return true }, "")
	for name, h := range map[string]http.HandlerFunc{"request": m.handleRequest, "renew": m.handleRenew} {
		t.Run(name, func(t *testing.T) {
			body := &countingReader{r: strings.NewReader(`{"pad":"` + strings.Repeat("x", 4<<20) + `"}`)}
			rec := httptest.NewRecorder()
			h(rec, httptest.NewRequest(http.MethodPost, "/", body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if body.read > 256<<10 {
				t.Fatalf("read %d bytes of an oversized request", body.read)
			}
		})
	}
}

func TestReleaseOwner_RenewDoesNotBringAReleasedGrantBack(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, "")
	m.started = time.Now().Unix() - 3600
	tok := &Token{Scope: "lan", Owner: "node-a", Incarnation: 1, GrantedAt: time.Now(), ExpiresAt: time.Now().Add(tokenTTL), Nonce: "n1"}
	tok.Signature = tok.Sign(psk)
	held := *tok
	m.tokens["lan"] = &held

	if got := m.ReleaseOwner("node-a"); len(got) != 1 {
		t.Fatalf("released %v, want the one grant", got)
	}
	if rec := renewForTest(t, m, *tok); rec.Code != http.StatusNotFound {
		t.Fatalf("renewal after the release: status %d, want 404", rec.Code)
	}
	if len(m.GrantedScopes()) != 0 {
		t.Fatal("the released grant is back")
	}
}

func renewForTest(t *testing.T, m *Manager, tok Token) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(map[string]any{"token": tok, "nonce": randomHex(8), "timestamp": time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	m.handleRenew(rec, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b)))
	return rec
}
