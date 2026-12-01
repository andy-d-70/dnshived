// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package cluster

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnshived/internal/identity"
	"dnshived/internal/lease"
)

func manyScopeIdentity(role string, n int) identity.Identity {
	id := identity.Identity{ClusterID: "test-cluster", NodeID: role + "-n", Role: role,
		Leases: map[string]lease.Lease{}, DesiredOwners: map[string]string{}}
	for i := 0; i < n; i++ {
		s := fmt.Sprintf("scope-%04d", i)
		id.Leases[s] = lease.Lease{Scope: s, Owner: role, Generation: 123456, Incarnation: 1234, GrantedAt: 1764590000, ExpiresAt: 1764590030}
		id.Serving = append(id.Serving, s)
		id.DesiredOwners[s] = role
	}
	return id
}

func TestHandshake_ThousandScopesOnOneCoreBothDirections(t *testing.T) {
	const psk = "shared-secret"
	peer := NewObserver(manyScopeIdentity("core-2", 1000), "peer-addr", nil, psk)
	srv := httptest.NewServer(http.HandlerFunc(peer.HandlePing))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	self := manyScopeIdentity("core-1", 1000)
	if b, _ := json.Marshal(self); len(b) <= 64*1024 {
		t.Fatalf("test setup: identity is %d bytes, want more than the old 64 KiB cap", len(b))
	}
	o := NewObserver(self, "self-addr", []string{addr}, psk)
	o.probeAll()

	o.mu.RLock()
	ps := o.peers[addr]
	reachable, lastErr := ps.Reachable, ps.LastError
	leases := 0
	if ps.Identity != nil {
		leases = len(ps.Identity.Leases)
	}
	o.mu.RUnlock()
	if !reachable || leases != 1000 {
		t.Fatalf("reachable=%v leases=%d lastErr=%q, want a working handshake with all 1000 leases", reachable, leases, lastErr)
	}
}

func TestHandlePing_OversizedSignedRequestIsRefusedAsTooLarge(t *testing.T) {
	const psk = "shared-secret"
	o := NewObserver(identity.Identity{ClusterID: "test-cluster", NodeID: "self", Role: "core-1"}, "self-addr", nil, psk)
	body := strings.Repeat("x", maxIdentityBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ping", strings.NewReader(body))
	req.Header.Set(pingSigHeader, signPingBody([]byte(psk), []byte(body)))
	rr := httptest.NewRecorder()
	o.HandlePing(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rr.Body.String(), "handshake larger than") {
		t.Errorf("status %d body %q, want 413 naming the size", rr.Code, rr.Body.String())
	}
}
