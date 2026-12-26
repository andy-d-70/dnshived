// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"dnshived/internal/arbiter"
	"dnshived/internal/auth"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/identity"
)

// releaseSetup returns a core that holds and serves "office", and a second one that asks the same witness.
func releaseSetup(t *testing.T) (holder, other *Agent, relay *fakeRelayGate) {
	t.Helper()
	return releaseSetupWith(t, nil)
}

// releaseSetupWith lets a test decide whether the peer witness has the holder's leases.
func releaseSetupWith(t *testing.T, peerHasLeases func(context.Context, uint64) bool) (holder, other *Agent, relay *fakeRelayGate) {
	t.Helper()
	witness := func(leases func(context.Context, uint64) bool) string {
		m := arbiter.New([]byte("cluster-psk"), func() bool { return true }, t.TempDir())
		m.SetLeaseWait(leases)
		m.ResumeGrants()
		mux := http.NewServeMux()
		m.AddRoutes(mux)
		srv := httptest.NewServer(auth.New([]config.APIToken{{Name: "admin", Token: "adm-tok", Role: "admin"}}).Wrap(mux))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	self, peer := witness(nil), witness(peerHasLeases)

	path, relay := startFakeRelayGate(t)
	agentFor := func(nodeID string) *Agent {
		a := newRelayGateAgent(t, path)
		a.nodeID = nodeID
		a.observer = cluster.NewObserver(identity.Identity{ClusterID: "c", NodeID: nodeID, Role: config.RoleCore1}, self, nil, "cluster-psk")
		setPeer(a.observer, peer, config.RoleCore3, true)
		a.SetSelfAddr(self)
		return a
	}
	holder, other = agentFor("core-1"), agentFor("core-2")

	if !holder.openGate("office", "test") {
		t.Fatal("holder could not open the gate")
	}
	holder.serving["office"] = true
	if other.acquireWitness("office") {
		t.Fatal("second core got the scope while it was held")
	}
	return holder, other, relay
}

func getsScope(a *Agent, within time.Duration) bool {
	for deadline := time.Now().Add(within); ; time.Sleep(20 * time.Millisecond) {
		if a.acquireWitness("office") {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

func TestCloseGate_ReleasesTheScopeForTheNextCore(t *testing.T) {
	holder, other, _ := releaseSetup(t)
	if !holder.closeGate("office", "moved") {
		t.Fatal("close failed")
	}
	if !getsScope(other, 2*time.Second) {
		t.Fatal("scope still held 2 s after its relay closed")
	}
}

func TestCloseGate_KeepsTheGrantWhenTheRelayWasNotAsked(t *testing.T) {
	holder, other, _ := releaseSetup(t)
	delete(holder.relayAuthorized, "office") // as after a daemon restart: the relay's gate may still be open
	holder.closeGate("office", "moved")
	if getsScope(other, 300*time.Millisecond) {
		t.Fatal("grant released without the relay confirming the close")
	}
}

func TestCloseGate_KeepsTheGrantWhenTheRelayRefusesToClose(t *testing.T) {
	holder, other, relay := releaseSetup(t)
	relay.failRevoke(true)
	if holder.closeGate("office", "moved") {
		t.Fatal("close reported as done")
	}
	if getsScope(other, 300*time.Millisecond) {
		t.Fatal("grant released although the relay did not close")
	}
}

func TestRenewScope_DoesNotReopenAScopeClosedSinceTheRoundBegan(t *testing.T) {
	holder, other, relay := releaseSetup(t)
	holder.closeGate("office", "moved")
	before := len(relay.seen())
	holder.renewScope("office", false, nil) // serving still says true until the pass ends
	if got := relay.seen()[before:]; len(got) != 0 {
		t.Fatalf("renewal talked to the relay after the close: %v", got)
	}
	if !getsScope(other, 2*time.Second) {
		t.Fatal("renewal took the released scope back")
	}
}

func TestCloseGate_KeepsTheGrantWhileOwnLeasesAreUnreplicated(t *testing.T) {
	holder, other, _ := releaseSetup(t)
	holder.SetLeasesSettled(func(context.Context) (uint64, bool) { return 0, false })
	if !holder.closeGate("office", "moved") {
		t.Fatal("close failed")
	}
	if getsScope(other, 300*time.Millisecond) {
		t.Fatal("grant released before the holder's leases were replicated")
	}
}

func TestCloseGate_KeepsEveryGrantWhileAPeerLacksTheLeases(t *testing.T) {
	holder, other, _ := releaseSetupWith(t, func(context.Context, uint64) bool { return false })
	holder.SetLeasesSettled(func(context.Context) (uint64, bool) { return 42, true })
	held := holder.tokensFor("office")
	if len(held) != 2 {
		t.Fatalf("holder has %d grants, want 2", len(held))
	}
	if !holder.closeGate("office", "moved") {
		t.Fatal("close failed")
	}
	if getsScope(other, 500*time.Millisecond) {
		t.Fatal("scope released although a peer does not have the leases yet")
	}
	if _, _, ok := other.acquireFromInstance("office", arbiterCandidate{addr: holder.selfAddr}); ok {
		t.Fatal("the holder's own witness released its grant although a peer does not have the leases yet")
	}
}

func TestCloseGate_ReleasesOnceThePeerHasTheLeases(t *testing.T) {
	asked := make(chan uint64, 8)
	holder, other, _ := releaseSetupWith(t, func(_ context.Context, rev uint64) bool {
		asked <- rev
		return true
	})
	holder.SetLeasesSettled(func(context.Context) (uint64, bool) { return 42, true })
	if !holder.closeGate("office", "moved") {
		t.Fatal("close failed")
	}
	if !getsScope(other, 2*time.Second) {
		t.Fatal("scope still held 2 s after its relay closed")
	}
	if len(asked) == 0 || <-asked != 42 {
		t.Fatal("the peer was not asked for the holder's lease revision")
	}
}
