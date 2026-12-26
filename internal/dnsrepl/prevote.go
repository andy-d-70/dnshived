// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsrepl

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Before raising the term a core asks whether an election could succeed. A core that was cut off otherwise comes back
// with a high term and makes the working leader give way, once per election it held on its own.

const pathPreVote = "/prevote"

type preVoter interface {
	PreVote(ctx context.Context, peer string, req VoteReq) (VoteResp, error)
}

func (t *HTTPTransport) PreVote(ctx context.Context, peer string, req VoteReq) (VoteResp, error) {
	var out VoteResp
	err := t.post(ctx, peer, pathPreVote, req, &out)
	if olderPeer(err) {
		// An older version has no such route; it votes as it always did.
		return VoteResp{Granted: true}, nil
	}
	return out, err
}

// olderPeer reports the answer of a version without the route: its login layer turns the unknown path away (401)
// before the router can say it does not exist (404).
func olderPeer(err error) bool {
	var st *statusError
	return errors.As(err, &st) && (st.code == http.StatusNotFound || st.code == http.StatusUnauthorized)
}

// preVoteReq is the request Campaign would send, without changing anything.
func (n *Node) preVoteReq() (req VoteReq, peers []string, needed int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	rev, term, _ := n.st.Head()
	req = VoteReq{Term: n.term + 1, Candidate: n.cfg.ID, LastRev: rev, LastTerm: term, Membership: n.cfg.Membership}
	return req, n.Peers(), n.cfg.majority()
}

// wouldVote answers a pre-vote: nothing is stored.
func (n *Node) wouldVote(req VoteReq) (VoteResp, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if req.Membership != n.cfg.Membership {
		return VoteResp{Term: n.term}, ErrMembership
	}
	rev, term, _ := n.st.Head()
	upToDate := req.LastTerm > term || req.LastTerm == term && req.LastRev >= rev
	return VoteResp{Term: n.term, Granted: req.Term > n.term && n.role != Leader && upToDate}, nil
}

// HandlePreVote refuses while this core still hears its leader.
func (d *Driver) HandlePreVote(req VoteReq) (VoteResp, error) {
	resp, err := d.node.wouldVote(req)
	d.mu.Lock()
	if time.Since(d.leaderHeard) < d.cfg.ElectionMin {
		resp.Granted = false
	}
	d.mu.Unlock()
	return resp, err
}

func (d *Driver) leaderSpoke() {
	d.mu.Lock()
	d.leaderHeard = time.Now()
	d.resetDeadlineLocked(d.leaderHeard)
	d.mu.Unlock()
}

// election campaigns once a majority would vote for this core.
func (d *Driver) election() {
	pv, ok := d.tr.(preVoter)
	req, peers, needed := d.node.preVoteReq()
	if !ok || needed <= 1 {
		d.campaign()
		return
	}
	var mu sync.Mutex
	yes := 1
	for _, p := range peers {
		d.wg.Add(1)
		go func(p string) {
			defer d.wg.Done()
			ctx, cancel := d.ctx(d.cfg.RPCTimeout)
			defer cancel()
			resp, err := pv.PreVote(ctx, p, req)
			if err != nil {
				return
			}
			if !resp.Granted {
				if err := d.node.adopt(resp.Term); err != nil {
					d.cfg.Log("[DNSREPL] pre-vote from %s: %v", p, err)
				}
				return
			}
			mu.Lock()
			yes++
			reached := yes == needed
			mu.Unlock()
			// Only if nothing moved since the question: a leader may have appeared meanwhile.
			if reached && d.node.Role() != Leader && d.node.Term() == req.Term-1 {
				d.campaign()
			}
		}(p)
	}
}

// adopt takes over a higher term learned from a refusal.
func (n *Node) adopt(term uint64) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.observeLocked(term)
}
