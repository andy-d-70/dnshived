package main

import (
	"net/http/httptest"
	"testing"

	"dnshived/internal/cluster"
	"dnshived/internal/identity"
)

func TestPeerAllow_FollowsMembershipChanges(t *testing.T) {
	o := cluster.NewObserver(identity.Identity{ClusterID: "c", NodeID: "self", Role: "core-1"}, "192.0.2.51:9443", nil, "")
	o.SetTrustedHosts([]string{"192.0.2.51", "192.0.2.26", "192.0.2.55"})
	allow := peerAllow(o, []string{"192.0.2.51", "192.0.2.26", "192.0.2.55"})
	from := func(ip string) bool {
		r := httptest.NewRequest("POST", "/internal/cfgrepl/append", nil)
		r.RemoteAddr = ip + ":40000"
		return allow(r)
	}
	if !from("192.0.2.55") || from("192.0.2.52") {
		t.Fatal("start list not applied")
	}
	o.SetTrustedHosts([]string{"192.0.2.51", "192.0.2.26", "192.0.2.52"})
	if from("192.0.2.55") || !from("192.0.2.52") {
		t.Error("the peer routes still use the list from the start: a replacement is refused until a restart")
	}
}

func TestPeerAllow_WithoutObserverUsesTheGivenList(t *testing.T) {
	allow := peerAllow(nil, []string{"192.0.2.26"})
	r := httptest.NewRequest("POST", "/x", nil)
	r.RemoteAddr = "192.0.2.99:1"
	if allow(r) {
		t.Error("a host outside the list was allowed")
	}
}
