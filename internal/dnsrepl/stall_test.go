// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dnsrepl

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"dnshived/internal/dnsstore/vfs/faultfs"
)

func TestNode_FollowerReplacesItsNewerUncommittedRecord(t *testing.T) {
	n1, s1 := newNode(t, "n1", faultfs.New(1), true)
	n2, s2 := newNode(t, "n2", faultfs.New(2), true)
	n3, s3 := newNode(t, "n3", faultfs.New(3), true)
	defer s1.Close()
	defer s2.Close()
	defer s3.Close()
	elect := func(c *Node, id string, voter *Node, vid string) {
		req, _, err := c.Campaign()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := voter.HandleVote(req)
		if err != nil || !resp.Granted {
			t.Fatalf("%s: vote from %s: %+v %v", id, vid, resp, err)
		}
		if won, err := c.OnVote(vid, req, resp); err != nil || !won {
			t.Fatalf("%s did not win: %v %v", id, won, err)
		}
	}
	// send replicates from leader to f until there is nothing left to send.
	send := func(leader, f *Node, fid string) error {
		for i := 0; i < 10; i++ {
			kind, req, _, err := leader.Replicate(fid)
			if err != nil || kind != SendAppend {
				t.Fatalf("replicate to %s: kind %v %v", fid, kind, err)
			}
			resp, err := f.HandleAppend(req)
			if err != nil {
				return err
			}
			if err := leader.OnAppendResp(fid, req, resp); err != nil {
				return err
			}
			if resp.Success && req.LeaderCommit == leader.st.CommitIndex() {
				if h, _, _ := leader.st.Head(); resp.Match == h {
					return nil
				}
			}
		}
		t.Fatalf("%s never caught up", fid)
		return nil
	}

	elect(n3, "n3", n2, "n2")
	for _, f := range []struct {
		n  *Node
		id string
	}{{n1, "n1"}, {n2, "n2"}} {
		if err := send(n3, f.n, f.id); err != nil {
			t.Fatal(err)
		}
	}
	n3.StepDown()
	elect(n3, "n3", n2, "n2") // record 2 at term 2, never sent
	n3.StepDown()
	if _, err := n1.HandleVote(VoteReq{Term: n3.Term(), Candidate: "x", Membership: 1}); err != nil {
		t.Fatal(err)
	}
	elect(n1, "n1", n2, "n2") // record 2 at term 3, never sent
	n1.StepDown()
	if _, err := n3.HandleVote(VoteReq{Term: n1.Term(), Candidate: "x", Membership: 1}); err != nil {
		t.Fatal(err)
	}
	elect(n3, "n3", n2, "n2") // record 3 at term 4

	if err := send(n3, n1, "n1"); err != nil {
		t.Fatalf("the follower must replace its own uncommitted record: %v", err)
	}
	_, lt, lc := s3.Head()
	_, ft, fc := s1.Head()
	if lt != ft || lc != fc {
		t.Fatal("the follower does not match the leader")
	}
	if err := s1.Verify(); err != nil {
		t.Fatal(err)
	}
}

type flakyTransport struct{ err error }

func (f *flakyTransport) Vote(context.Context, string, VoteReq) (VoteResp, error) {
	return VoteResp{}, f.err
}

func (f *flakyTransport) Append(_ context.Context, _ string, req AppendReq) (AppendResp, error) {
	return AppendResp{Term: req.Term, Success: true, Match: req.PrevRev + uint64(len(req.Entries))}, f.err
}

func (f *flakyTransport) Snapshot(context.Context, string, SnapReq) (SnapResp, error) {
	return SnapResp{}, f.err
}

func TestDriver_LogsOnceWhenReplicationFailsAndRecovers(t *testing.T) {
	n, st := newNode(t, "n1", faultfs.New(1), true)
	defer st.Close()
	req, _, err := n.Campaign()
	if err != nil {
		t.Fatal(err)
	}
	if won, err := n.OnVote("n2", req, VoteResp{Term: req.Term, Granted: true}); err != nil || !won {
		t.Fatal(won, err)
	}
	var lines []string
	tr := &flakyTransport{err: errors.New("refused: boom")}
	d := NewDriver(n, tr, DriverConfig{Log: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }})
	for range 3 {
		d.replicateOnce("n2")
	}
	tr.err = nil
	for range 3 {
		d.replicateOnce("n2")
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "n2") || !strings.Contains(lines[0], "boom") || !strings.Contains(lines[1], "again") {
		t.Fatalf("log lines = %q, want one failure and one recovery", lines)
	}
}

func TestDriver_LogsOnceWhenItRefusesAnAppend(t *testing.T) {
	n, st := newNode(t, "n2", faultfs.New(1), true)
	defer st.Close()
	var lines []string
	d := NewDriver(n, &flakyTransport{}, DriverConfig{Log: func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }})
	bad := AppendReq{Term: 1, Leader: "n1", Membership: 9}
	for range 3 {
		_, _ = d.HandleAppend(bad)
	}
	if _, err := d.HandleAppend(AppendReq{Term: 1, Leader: "n1", Membership: 1, PrevChain: genesis(t, st)}); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "n1") || !strings.Contains(lines[1], "again") {
		t.Fatalf("log lines = %q, want one refusal and one recovery", lines)
	}
}

func TestDriver_ProblemsReportsALastingRefusalAndManyElections(t *testing.T) {
	n, st := newNode(t, "n2", faultfs.New(1), true)
	defer st.Close()
	d := NewDriver(n, &flakyTransport{}, DriverConfig{})
	start := time.Unix(10_000, 0)
	d.report("taking records from n1", errors.New("boom"), start)
	d.report("replication to n3", errors.New("down"), start)
	if got := d.Problems(start.Add(59 * time.Second)); len(got) != 0 {
		t.Fatalf("a short failure is not a problem: %q", got)
	}
	got := d.Problems(start.Add(time.Minute))
	if len(got) != 1 || !strings.Contains(got[0], "n1") || !strings.Contains(got[0], "boom") {
		t.Fatalf("problems = %q, want only the lasting refusal", got)
	}
	d.report("taking records from n1", nil, start.Add(2*time.Minute))
	if got := d.Problems(start.Add(3 * time.Minute)); len(got) != 0 {
		t.Fatalf("recovered: %q", got)
	}

	for term := uint64(1); term <= 9; term++ {
		d.noteTerm(term, start.Add(time.Duration(term)*time.Second))
	}
	if got := d.Problems(start.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("a few elections are normal: %q", got)
	}
	d.noteTerm(10, start.Add(10*time.Second))
	d.noteTerm(10, start.Add(11*time.Second))
	d.noteTerm(11, start.Add(12*time.Second))
	got = d.Problems(start.Add(time.Minute))
	if len(got) != 1 || got[0] != ElectingProblem {
		t.Fatalf("problems = %q, want %q", got, ElectingProblem)
	}
	if got := d.Problems(start.Add(10 * time.Minute)); len(got) != 0 {
		t.Fatalf("old elections must age out: %q", got)
	}
}
