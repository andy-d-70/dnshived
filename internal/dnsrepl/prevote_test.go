// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsrepl

import "testing"

func TestPreVoteStoresNothingAndRefusesALeader(t *testing.T) {
	c := newSim(t, 1, 3)
	n := c.nodes[c.ids[0]].n
	req, peers, needed := n.preVoteReq()
	if len(peers) != 2 || needed != 2 || req.Term != n.Term()+1 {
		t.Fatalf("request = %+v, peers %v, needed %d", req, peers, needed)
	}
	other := c.nodes[c.ids[1]].n
	before := other.Term()
	resp, err := other.wouldVote(req)
	if err != nil || !resp.Granted {
		t.Fatalf("wouldVote = %+v, %v", resp, err)
	}
	if other.Term() != before || other.votedFor != "" {
		t.Fatal("a pre-vote must change nothing")
	}
	stale := req
	stale.Term = before
	if resp, _ := other.wouldVote(stale); resp.Granted {
		t.Fatal("a term that is not newer must be refused")
	}
	other.role = Leader
	if resp, _ := other.wouldVote(req); resp.Granted {
		t.Fatal("a leader must refuse")
	}
	other.role = Follower
	bad := req
	bad.Membership++
	if _, err := other.wouldVote(bad); err == nil {
		t.Fatal("another membership must be refused")
	}
}

func TestOlderPeerIsRecognised(t *testing.T) {
	for code, want := range map[int]bool{401: true, 404: true, 403: false, 409: false, 500: false} {
		if got := olderPeer(&statusError{code: code}); got != want {
			t.Errorf("%d: older = %v, want %v", code, got, want)
		}
	}
}
