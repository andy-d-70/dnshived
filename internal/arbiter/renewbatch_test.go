// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package arbiter

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandleRenewBatch_ARefusalLeavesTheOthers(t *testing.T) {
	m := New([]byte("test-psk"), func() bool { return true }, t.TempDir())
	grant := func(scope string) Token {
		tok := Token{Scope: scope, Owner: "node", Incarnation: 1, ExpiresAt: time.Now().Add(10 * time.Second), Nonce: scope}
		tok.Signature = tok.Sign([]byte("test-psk"))
		return tok
	}
	forged := grant("b")
	forged.Owner = "intruder"
	other := grant("c")
	held := other
	held.Owner = "someone-else"
	m.tokens["c"] = &held
	now := time.Now().Unix()
	body, _ := json.Marshal(map[string]any{"items": []renewal{
		{grant("a"), "n1", now}, {forged, "n2", now}, {other, "n3", now}, {grant("d"), "n1", now}, {grant("e"), "n5", now},
	}})
	w := httptest.NewRecorder()
	m.handleRenewBatch(w, httptest.NewRequest(http.MethodPost, "/api/v1/token/renew-batch", bytes.NewReader(body)))
	var reply struct {
		Results []struct {
			Accepted bool   `json:"accepted"`
			Token    *Token `json:"token"`
		} `json:"results"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatalf("%d %s: %v", w.Code, w.Body, err)
	}
	// forged signature, held by another node, reused nonce are refused
	want := []bool{true, false, false, false, true}
	if len(reply.Results) != len(want) {
		t.Fatalf("%d results", len(reply.Results))
	}
	for i, r := range reply.Results {
		if r.Accepted != want[i] || r.Accepted && !r.Token.Verify([]byte("test-psk")) {
			t.Errorf("item %d: accepted=%v", i, r.Accepted)
		}
	}

	tooMany, _ := json.Marshal(map[string]any{"items": make([]renewal, MaxRenewBatch+1)})
	w = httptest.NewRecorder()
	m.handleRenewBatch(w, httptest.NewRequest(http.MethodPost, "/api/v1/token/renew-batch", bytes.NewReader(tooMany)))
	if w.Code != http.StatusBadRequest {
		t.Errorf("an oversized batch: %d", w.Code)
	}
}
