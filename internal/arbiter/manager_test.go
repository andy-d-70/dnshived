// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package arbiter

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func signRequest(psk []byte, scope, nodeID string, incarnation uint64, ts int64, nonce string) string {
	data := fmt.Sprintf("%s:%s:%d:%d:%s", scope, nodeID, incarnation, ts, nonce)
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(data))
	return hex.EncodeToString(mac.Sum(nil))
}

func newSignedRequestBody(psk []byte, scope, nodeID string) []byte {
	ts := time.Now().Unix()
	nonce := "test-nonce-" + scope + "-" + nodeID
	body, _ := json.Marshal(map[string]interface{}{
		"scope": scope, "node_id": nodeID, "incarnation": 1,
		"timestamp": ts, "nonce": nonce,
		"hmac": signRequest(psk, scope, nodeID, 1, ts, nonce),
	})
	return body
}

func TestUntrustedHostDeniedDespiteValidHMAC(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.SetTrustedHosts([]string{"192.0.2.22", "192.0.2.23", "192.0.2.24"})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/request",
		bytes.NewReader(newSignedRequestBody(psk, "rw-100", "rogue-node")))
	req.RemoteAddr = "192.0.2.43:55555" // not in trusted_hosts
	w := httptest.NewRecorder()

	m.handleRequest(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted host, got %d: %s", w.Code, w.Body.String())
	}
	if _, occupied := m.tokens["rw-100"]; occupied {
		t.Fatal("untrusted request must never actually grant a token")
	}
}

// TestTrustedHostStillGrantedWithValidHMAC confirms the allowlist doesn't
// break the legitimate path when it's actually configured.
func TestTrustedHostStillGrantedWithValidHMAC(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.ResumeGrants()
	m.SetTrustedHosts([]string{"192.0.2.22"})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/request",
		bytes.NewReader(newSignedRequestBody(psk, "rw-100", "core-1")))
	req.RemoteAddr = "192.0.2.22:55555"
	w := httptest.NewRecorder()

	m.handleRequest(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for trusted host, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Accepted {
		t.Fatal("expected grant to be accepted for a trusted host")
	}
}

// TestEmptyTrustedHostsFailsOpen confirms an upgraded-but-not-yet-
// reconfigured cluster (no trusted_hosts set) keeps today's exact
// behavior.
func TestEmptyTrustedHostsFailsOpen(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.ResumeGrants()
	// No SetTrustedHosts call at all — zero value.

	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/request",
		bytes.NewReader(newSignedRequestBody(psk, "rw-100", "any-node")))
	req.RemoteAddr = "203.0.113.99:55555" // arbitrary, unconfigured
	w := httptest.NewRecorder()

	m.handleRequest(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected fail-open 200 with no trusted_hosts configured, got %d: %s", w.Code, w.Body.String())
	}
}

// TestUntrustedHostDeniedOnRenewToo covers handleRenew, not just
// handleRequest.
func TestUntrustedHostDeniedOnRenewToo(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.SetTrustedHosts([]string{"192.0.2.22"})

	// Seed a token directly (bypassing handleRequest) so renew has
	// something to act on.
	tok := &Token{
		Scope: "rw-100", Owner: "rogue-node", Incarnation: 1,
		GrantedAt: time.Now(), ExpiresAt: time.Now().Add(15 * time.Second),
		Nonce: "seed-nonce",
	}
	tok.Signature = tok.Sign(psk)
	m.tokens["rw-100"] = tok

	body, _ := json.Marshal(map[string]interface{}{
		"token": tok, "timestamp": time.Now().Unix(), "nonce": "renew-nonce",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/renew", bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.43:55555" // not trusted
	w := httptest.NewRecorder()

	m.handleRenew(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted renew, got %d: %s", w.Code, w.Body.String())
	}
}

// renewRequest builds a signed handleRenew request body for tok.
func renewRequest(tok *Token) *http.Request {
	body, _ := json.Marshal(map[string]interface{}{
		"token": tok, "timestamp": time.Now().Unix(), "nonce": "renew-nonce-" + tok.Nonce,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/renew", bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.22:55555"
	return req
}

// TestLoadTokens_MissingFileReturnsEmptyMap mirrors loadKnownScopes' own
// tolerance: a fresh install must never fail startup.
func TestLoadTokens_MissingFileReturnsEmptyMap(t *testing.T) {
	got := loadTokens(t.TempDir())
	if got == nil {
		t.Fatal("loadTokens returned nil, want a non-nil empty map")
	}
	if len(got) != 0 {
		t.Errorf("loadTokens = %v, want empty for a missing file", got)
	}
}

func TestLoadTokens_CorruptFileReturnsEmptyMap(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(tokensPath(dir), []byte("not json"), 0o640); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got := loadTokens(dir)
	if len(got) != 0 {
		t.Errorf("loadTokens = %v, want empty for a corrupt file", got)
	}
}

// The file is written only when a holder changes, so an old expiry time in it says nothing: the recorded holder
// counts as valid for one more lifetime.
func TestLoadTokens_RecordedHolderValidForOneLifetime(t *testing.T) {
	dir := t.TempDir()
	old := &Token{Scope: "rw-100", Owner: "core-1", Incarnation: 1, ExpiresAt: time.Now().Add(-time.Hour)}
	if err := saveTokens(dir, map[string]*Token{"rw-100": old}); err != nil {
		t.Fatalf("saveTokens: %v", err)
	}
	got := loadTokens(dir)["rw-100"]
	if got == nil || got.Expired() || got.ExpiresAt.After(time.Now().Add(tokenTTL)) {
		t.Errorf("loaded = %+v, want the holder, valid for one lifetime", got)
	}
}

// Renewals move only the expiry time and must not cause a disk write; a change of holder must.
func TestOnlyHolderChangesArePersisted(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.ResumeGrants()
	call := func(h http.HandlerFunc, body []byte) *Token {
		t.Helper()
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
		var resp struct {
			Accepted bool   `json:"accepted"`
			Token    *Token `json:"token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || !resp.Accepted {
			t.Fatalf("not accepted: %d %s", w.Code, w.Body.String())
		}
		return resp.Token
	}
	written := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		d := m.dirty
		m.dirty = false
		return d
	}
	tok := call(m.handleRequest, newSignedRequestBody(psk, "rw-100", "core-2"))
	if !written() {
		t.Error("a new grant was not marked for writing")
	}
	body, err := json.Marshal(map[string]any{"token": tok, "nonce": "renew-1", "timestamp": time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	call(m.handleRenew, body)
	if written() {
		t.Error("a renewal was marked for writing")
	}
	if m.ReleaseOwner("core-2"); !written() {
		t.Error("a release was not marked for writing")
	}
}

func TestTokenPersistence_SurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	psk := []byte("test-psk")

	m1 := New(psk, func() bool { return true }, dir)
	m1.ResumeGrants()
	m1.SetTrustedHosts([]string{"192.0.2.22"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/request",
		bytes.NewReader(newSignedRequestBody(psk, "rw-100", "core-2")))
	req.RemoteAddr = "192.0.2.22:55555"
	w := httptest.NewRecorder()
	m1.handleRequest(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("grant failed: %d: %s", w.Code, w.Body.String())
	}

	m1.mu.Lock()
	snapshot := make(map[string]*Token, len(m1.tokens))
	for k, v := range m1.tokens {
		snapshot[k] = v
	}
	m1.mu.Unlock()
	if err := saveTokens(dir, snapshot); err != nil {
		t.Fatalf("saveTokens: %v", err)
	}

	m2 := New(psk, func() bool { return true }, dir)
	if _, ok := m2.tokens["rw-100"]; !ok {
		t.Fatal("a fresh Manager built against the same dataDir has no memory of the prior grant — persistence did not survive the simulated restart")
	}

	m2.SetTrustedHosts([]string{"192.0.2.22"})
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/token/request",
		bytes.NewReader(newSignedRequestBody(psk, "rw-100", "core-1")))
	req2.RemoteAddr = "192.0.2.22:55555"
	w2 := httptest.NewRecorder()
	m2.handleRequest(w2, req2)
	var resp struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Accepted {
		t.Fatal("a restarted arbiter granted a CONFLICTING token to a different node for a scope it should still remember worker-b holds — this is the exact dual-active mechanism from the live incident")
	}
}

func TestHandleRenew_SelfHealsFromValidSignedTokenAfterRestart(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.SetTrustedHosts([]string{"192.0.2.22"})

	tok := &Token{
		Scope: "rw-100", Owner: "core-2", Incarnation: 3,
		GrantedAt: time.Now().Add(-5 * time.Second), ExpiresAt: time.Now().Add(10 * time.Second),
		Nonce: "pre-restart-nonce",
	}
	tok.Signature = tok.Sign(psk)
	if _, ok := m.tokens["rw-100"]; ok {
		t.Fatal("precondition failed: token should not be pre-seeded")
	}

	w := httptest.NewRecorder()
	m.handleRenew(w, renewRequest(tok))

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (self-healed renewal), got %d: %s", w.Code, w.Body.String())
	}
	m.mu.Lock()
	_, known := m.tokens["rw-100"]
	m.mu.Unlock()
	if !known {
		t.Error("renewal succeeded but did not re-seed m.tokens — a subsequent conflicting grant would not be denied")
	}
}

// TestHandleRenew_RejectsExpiredTokenEvenWithValidSignature confirms the
// self-heal path above is not a blanket bypass.
func TestHandleRenew_RejectsExpiredTokenEvenWithValidSignature(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.SetTrustedHosts([]string{"192.0.2.22"})

	tok := &Token{
		Scope: "rw-100", Owner: "core-2", Incarnation: 1,
		GrantedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(-time.Second),
		Nonce: "expired-nonce",
	}
	tok.Signature = tok.Sign(psk)

	w := httptest.NewRecorder()
	m.handleRenew(w, renewRequest(tok))

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for an expired token even with a valid signature, got %d: %s", w.Code, w.Body.String())
	}
}

func requestGrant(t *testing.T, m *Manager, psk []byte, scope, nodeID string) bool {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/request",
		bytes.NewReader(newSignedRequestBody(psk, scope, nodeID)))
	w := httptest.NewRecorder()
	m.handleRequest(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("request %s/%s: status %d: %s", scope, nodeID, w.Code, w.Body.String())
	}
	var resp struct {
		Accepted bool `json:"accepted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.Accepted
}

func TestHandleRequest_PausedAfterStart(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())

	if requestGrant(t, m, psk, "rw-100", "core-1") {
		t.Fatal("a just-started arbiter granted a new token; it may have forgotten a still-valid grant for this scope")
	}
	if _, ok := m.tokens["rw-100"]; ok {
		t.Fatal("a deferred request must not store a token")
	}
}

func TestHandleRequest_PauseAllowsCurrentOwner(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.tokens["rw-100"] = &Token{Scope: "rw-100", Owner: "core-2", Incarnation: 1, ExpiresAt: time.Now().Add(tokenTTL)}

	if !requestGrant(t, m, psk, "rw-100", "core-2") {
		t.Fatal("the remembered owner of a still-valid token was refused during the pause")
	}
	if requestGrant(t, m, psk, "rw-100", "core-1") {
		t.Fatal("a different node was granted a scope with a valid owner")
	}
}

func TestHandleRequest_GrantsAfterPause(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.grantsPausedUntil = time.Now().Add(-time.Second)

	if !requestGrant(t, m, psk, "rw-100", "core-1") {
		t.Fatal("grant refused after the pause ended")
	}
}

func TestManager_ReleaseOwner(t *testing.T) {
	m := New([]byte("test-psk"), func() bool { return true }, t.TempDir())
	for scope, owner := range map[string]string{"a": "core-2-old", "b": "core-1-x", "c": "core-2-old"} {
		m.tokens[scope] = &Token{Scope: scope, Owner: owner, ExpiresAt: time.Now().Add(15 * time.Second)}
	}

	got := m.ReleaseOwner("core-2-old")

	if len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Errorf("released = %v, want [a c]", got)
	}
	if _, ok := m.tokens["b"]; !ok {
		t.Error("another owner's grant was dropped")
	}
	if len(m.tokens) != 1 {
		t.Errorf("tokens left = %d, want 1", len(m.tokens))
	}
	if m.ReleaseOwner("") != nil {
		t.Error("an empty node id must release nothing")
	}
}

func TestManager_StopPersisting(t *testing.T) {
	m := New([]byte("test-psk"), func() bool { return true }, t.TempDir())
	m.dirty = true
	m.StopPersisting()
	if m.dataDir != "" || m.dirty {
		t.Errorf("dataDir = %q, dirty = %v; want no target and nothing pending", m.dataDir, m.dirty)
	}
}

func requestAt(t *testing.T, m *Manager, psk []byte, scope, nodeID string, ts int64, nonce string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{
		"scope": scope, "node_id": nodeID, "incarnation": 1,
		"timestamp": ts, "nonce": nonce,
		"hmac": signRequest(psk, scope, nodeID, 1, ts, nonce),
	})
	w := httptest.NewRecorder()
	m.handleRequest(w, httptest.NewRequest(http.MethodPost, "/api/v1/token/request", bytes.NewReader(body)))
	return w.Code
}

func TestHandleRequest_GrantsWithAnUnhealthyClock(t *testing.T) {
	saved := clockHealthy
	clockHealthy = func() bool { return false }
	t.Cleanup(func() { clockHealthy = saved })
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.grantsPausedUntil = time.Now().Add(-time.Second)

	if !requestGrant(t, m, psk, "rw-100", "core-1") {
		t.Fatal("grant refused because this core's clock is unhealthy")
	}
	if !m.clockBad.Load() {
		t.Error("unhealthy clock not recorded")
	}
	tok := m.tokens["rw-100"]
	w := httptest.NewRecorder()
	m.handleRenew(w, renewRequest(tok))
	if w.Code != http.StatusOK {
		t.Fatalf("renew refused with an unhealthy clock: %d %s", w.Code, w.Body.String())
	}
}

func TestHandleRequest_TimestampWindow(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.grantsPausedUntil = time.Now().Add(-time.Second)
	now := time.Now().Unix()
	m.started = now - nonceMaxAge
	cases := []struct {
		name   string
		offset int64
		want   int
	}{
		{"requester 30 s ahead", 30, http.StatusOK},
		{"requester 30 s behind", -30, http.StatusOK},
		{"requester at the limit", timestampWindow, http.StatusOK},
		{"requester past the limit", timestampWindow + 2, http.StatusBadRequest},
	}
	for i, c := range cases {
		scope := fmt.Sprintf("rw-%d", i)
		if got := requestAt(t, m, psk, scope, "core-1", now+c.offset, "n-"+scope); got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}
	if got := requestAt(t, m, psk, "rw-0", "core-1", now+30, "n-rw-0"); got != http.StatusBadRequest {
		t.Errorf("replayed nonce: status %d, want %d", got, http.StatusBadRequest)
	}
}

func TestNonceOutlivesTheTimestampWindow(t *testing.T) {
	if nonceMaxAge < 2*timestampWindow {
		t.Fatalf("nonceMaxAge %d s < 2 x timestampWindow %d s: a request stamped ahead could be replayed after its nonce is dropped",
			nonceMaxAge, timestampWindow)
	}
}

func TestHandleRequest_RefusesRequestsSignedBeforeStart(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.grantsPausedUntil = time.Now().Add(-time.Second)
	now := time.Now().Unix()
	m.started = now - 20

	if got := requestAt(t, m, psk, "rw-1", "core-1", now-30, "n-old"); got != http.StatusBadRequest {
		t.Errorf("request signed before the restart: status %d, want %d", got, http.StatusBadRequest)
	}
	if got := requestAt(t, m, psk, "rw-2", "core-1", now-10, "n-new"); got != http.StatusOK {
		t.Errorf("request signed after the start: status %d, want %d", got, http.StatusOK)
	}
	m.started = now - nonceMaxAge
	if got := requestAt(t, m, psk, "rw-3", "core-1", now-30, "n-late"); got != http.StatusOK {
		t.Errorf("request from a peer 30 s behind, long after the start: status %d, want %d", got, http.StatusOK)
	}
}

func TestHandleRenew_RefusesRequestsSignedBeforeStart(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.started = time.Now().Unix() + 5
	tok := &Token{Scope: "rw-100", Owner: "core-2", Incarnation: 1, GrantedAt: time.Now(), ExpiresAt: time.Now().Add(tokenTTL), Arbiter: "a"}
	tok.Signature = tok.Sign(psk)
	m.tokens["rw-100"] = tok
	w := httptest.NewRecorder()
	m.handleRenew(w, renewRequest(tok))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "signed before restart") {
		t.Fatalf("renew signed before the start: status %d, want %d (%s)", w.Code, http.StatusBadRequest, w.Body.String())
	}
}

func TestDrop_RemovesOnlyTheGrantThatWasHeld(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.ResumeGrants()
	dropped := 0
	m.SetOnDrop(func() { dropped++ })
	mux := http.NewServeMux()
	m.AddRoutes(mux)

	post := func(path string, body []byte) (int, map[string]json.RawMessage) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
		var out map[string]json.RawMessage
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	grant := func(node, nonce string) (Token, bool) {
		ts := time.Now().Unix()
		body, _ := json.Marshal(map[string]any{"scope": "rw-100", "node_id": node, "incarnation": 1,
			"timestamp": ts, "nonce": nonce, "hmac": signRequest(psk, "rw-100", node, 1, ts, nonce)})
		_, out := post("/api/v1/token/request", body)
		var tok Token
		_ = json.Unmarshal(out["token"], &tok)
		return tok, string(out["accepted"]) == "true"
	}
	drop := func(tok Token) int {
		body, _ := json.Marshal(map[string]any{"tokens": []Token{tok}, "lease_rev": 0})
		code, _ := post("/api/v1/token/drop", body)
		return code
	}

	old, ok := grant("core-1", "n1")
	if !ok {
		t.Fatal("first grant refused")
	}
	renewed, ok := grant("core-1", "n2")
	if !ok {
		t.Fatal("renewal refused")
	}
	forged := renewed
	forged.Signature = "00"
	for name, tok := range map[string]Token{"an older token": old, "a forged token": forged} {
		if code := drop(tok); code != http.StatusOK {
			t.Fatalf("drop of %s: status %d", name, code)
		}
		if _, ok := grant("core-2", "other-"+name); ok {
			t.Fatalf("drop of %s released the newer grant", name)
		}
	}
	if dropped != 0 {
		t.Fatalf("onDrop ran %d times before anything was released", dropped)
	}
	if code := drop(renewed); code != http.StatusOK {
		t.Fatalf("drop of the held token: status %d", code)
	}
	if _, ok := grant("core-2", "n3"); !ok {
		t.Fatal("scope still held after its holder released it")
	}
	if dropped != 1 {
		t.Fatalf("onDrop ran %d times, want 1", dropped)
	}
}

func TestDrop_RenewDoesNotBringADroppedGrantBack(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.ResumeGrants()
	mux := http.NewServeMux()
	m.AddRoutes(mux)

	n := 0
	post := func(path string, body any) (int, Token) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
		var out struct {
			Accepted bool  `json:"accepted"`
			Token    Token `json:"token"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if !out.Accepted {
			return w.Code, Token{}
		}
		return w.Code, out.Token
	}
	grant := func(node string) Token {
		t.Helper()
		n++
		ts, nonce := time.Now().Unix(), fmt.Sprintf("g%d", n)
		_, tok := post("/api/v1/token/request", map[string]any{"scope": "rw-100", "node_id": node, "incarnation": 1,
			"timestamp": ts, "nonce": nonce, "hmac": signRequest(psk, "rw-100", node, 1, ts, nonce)})
		return tok
	}
	renew := func(tok Token) (int, Token) {
		t.Helper()
		n++
		return post("/api/v1/token/renew", map[string]any{"token": tok, "nonce": fmt.Sprintf("r%d", n), "timestamp": time.Now().Unix()})
	}
	drop := func(tok Token) {
		t.Helper()
		if code, _ := post("/api/v1/token/drop", map[string]any{"tokens": []Token{tok}, "lease_rev": 0}); code != http.StatusOK {
			t.Fatalf("drop: status %d", code)
		}
	}

	older := grant("core-1")
	held := grant("core-1")
	drop(held)
	for name, tok := range map[string]Token{"the dropped token": held, "an older token of the dropped grant": older} {
		if code, _ := renew(tok); code != http.StatusNotFound {
			t.Fatalf("renew with %s: status %d, want 404", name, code)
		}
	}
	if m.GrantedScopes()["rw-100"] {
		t.Fatal("a late renewal brought the dropped grant back")
	}

	other := Token{Scope: "rw-200", Owner: "core-1", Incarnation: 1, ExpiresAt: time.Now().Add(tokenTTL), Nonce: "x"}
	other.Signature = other.Sign(psk)
	if code, tok := renew(other); code != http.StatusOK || tok.Scope != "rw-200" {
		t.Fatalf("reheal of a scope that was never dropped: status %d", code)
	}

	again := grant("core-1")
	if again.Scope == "" {
		t.Fatal("the former holder cannot be granted the scope again")
	}
	if code, _ := renew(again); code != http.StatusOK {
		t.Fatalf("renew of the new grant: status %d", code)
	}
}

func TestDrop_WaitsForTheLeases(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	caughtUp := false
	var asked []uint64
	m.SetLeaseWait(func(_ context.Context, rev uint64) bool {
		asked = append(asked, rev)
		return caughtUp
	})
	mux := http.NewServeMux()
	m.AddRoutes(mux)

	tok := &Token{Scope: "rw-100", Owner: "core-1", Incarnation: 1, ExpiresAt: time.Now().Add(tokenTTL), Nonce: "n"}
	tok.Signature = tok.Sign(psk)
	m.tokens["rw-100"] = tok
	drop := func(body map[string]any) int {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/token/drop", bytes.NewReader(raw)))
		return w.Code
	}
	held := []Token{*tok}
	forged := *tok
	forged.Signature = "00"
	expired := *tok
	expired.ExpiresAt = time.Now().Add(-time.Second)
	expired.Signature = expired.Sign(psk)

	steps := []struct {
		name     string
		caughtUp bool
		body     map[string]any
		code     int
		held     bool
		asks     int
	}{
		{"a holder that says nothing about leases", true, map[string]any{"tokens": held}, http.StatusConflict, true, 0},
		{"no valid token, no waiting", true, map[string]any{"tokens": []Token{forged}, "lease_rev": 7}, http.StatusOK, true, 0},
		{"an expired token, no waiting", true, map[string]any{"tokens": []Token{expired}, "lease_rev": 7}, http.StatusOK, true, 0},
		{"leases not here yet", false, map[string]any{"tokens": held, "lease_rev": 7}, http.StatusConflict, true, 1},
		{"a check releases nothing", true, map[string]any{"tokens": held, "lease_rev": 7, "check_only": true}, http.StatusOK, true, 1},
		{"leases are here", true, map[string]any{"tokens": held, "lease_rev": 7}, http.StatusOK, false, 1},
	}
	for _, s := range steps {
		caughtUp, asked = s.caughtUp, nil
		if code := drop(s.body); code != s.code {
			t.Fatalf("%s: status %d, want %d", s.name, code, s.code)
		}
		if got := m.GrantedScopes()["rw-100"]; got != s.held {
			t.Fatalf("%s: grant held = %v, want %v", s.name, got, s.held)
		}
		if len(asked) != s.asks || (s.asks > 0 && asked[0] != 7) {
			t.Fatalf("%s: waited for %v", s.name, asked)
		}
	}
}

// Meaningful under -race: answers and the persisted copy must not share memory with the live grant.
func TestManager_ConcurrentRequestAndRenew(t *testing.T) {
	psk := []byte("test-psk")
	m := New(psk, func() bool { return true }, t.TempDir())
	m.ResumeGrants()
	tok := Token{Scope: "rw-100", Owner: "core-1", Incarnation: 1, ExpiresAt: time.Now().Add(tokenTTL), Nonce: "x"}
	tok.Signature = tok.Sign(psk)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 300 {
				nonce := fmt.Sprint(g, "-", i)
				var body []byte
				handler := m.handleRenew
				if g%2 == 0 {
					body, _ = json.Marshal(map[string]any{"token": tok, "nonce": nonce, "timestamp": time.Now().Unix()})
				} else {
					ts := time.Now().Unix()
					body, _ = json.Marshal(map[string]any{"scope": "rw-100", "node_id": "core-1", "incarnation": 1,
						"timestamp": ts, "nonce": nonce, "hmac": signRequest(psk, "rw-100", "core-1", 1, ts, nonce)})
					handler = m.handleRequest
				}
				handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
			}
		}()
	}
	wg.Wait()
}

func TestDrop_UntrustedHostRefused(t *testing.T) {
	m := New([]byte("test-psk"), func() bool { return true }, t.TempDir())
	m.SetTrustedHosts([]string{"192.0.2.22"})
	mux := http.NewServeMux()
	m.AddRoutes(mux)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/token/drop", strings.NewReader(`{"tokens":[]}`))
	req.RemoteAddr = "192.0.2.43:55555"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", w.Code)
	}
}
