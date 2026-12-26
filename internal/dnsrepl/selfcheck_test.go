package dnsrepl

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func (l *live) quietCheck(t *testing.T, id string) map[string]PeerCheck {
	t.Helper()
	l.get(id).drv.CheckPeers(context.Background(), time.Millisecond)
	return l.get(id).drv.CheckStatus().Peers
}

func TestLive_SelfCheckSeesEqualCopiesAndSoundFiles(t *testing.T) {
	l := newLive(t, "n1", "n2", "n3")
	for _, id := range l.ids {
		l.start(id)
	}
	_, leader := l.waitLeader("")
	var rev uint64
	for i := range 20 {
		rev = l.propose(leader, i)
	}
	l.waitCommit(rev, l.ids...)
	for _, id := range l.ids {
		for peer, c := range l.quietCheck(t, id) {
			if c.Result != PeerSame {
				t.Errorf("%s sees %s as %q at %d", id, peer, c.Result, c.Rev)
			}
		}
		drv := l.get(id).drv
		drv.CheckData(context.Background())
		if st := drv.CheckStatus(); st.DataAt == 0 || st.DataError != "" {
			t.Errorf("%s data check: %+v", id, st)
		}
		if p := drv.Problems(time.Now()); len(p) != 0 {
			t.Errorf("%s reports %q", id, p)
		}
	}
}

type scriptedState struct {
	flakyTransport
	answers []StateResp
	errs    []error
}

func (s *scriptedState) State(context.Context, string, StateReq) (StateResp, error) {
	a, err := s.answers[0], s.errs[0]
	if len(s.answers) > 1 {
		s.answers, s.errs = s.answers[1:], s.errs[1:]
	}
	return a, err
}

func TestDriver_SelfCheckReportsADifferenceOnlyWhenItLasts(t *testing.T) {
	l := newLive(t, "n1")
	l.start("n1")
	_, ln := l.waitLeader("")
	l.waitCommit(l.propose(ln, 1), "n1")
	ln.drv.Stop()
	good := ln.n.State(StateReq{At: ln.st.LastMark().Rev})
	bad := good
	bad.Manifest = make([]byte, 32)

	// The node has no peers of its own here, so one is named for the comparison.
	ln.n.cfg.Peers = []string{"n2"}
	tr := &scriptedState{}
	var lines []string
	d := NewDriver(ln.n, tr, DriverConfig{Log: func(f string, a ...any) { lines = append(lines, f) }})
	script := func(resp []StateResp, errs ...error) string {
		tr.answers, tr.errs = resp, errs
		d.CheckPeers(context.Background(), time.Millisecond)
		return d.CheckStatus().Peers["n2"].Result
	}
	if got := script([]StateResp{bad, good}, nil, nil); got != PeerSame {
		t.Fatalf("a difference that is gone on the second look: %q", got)
	}
	if got := script([]StateResp{bad, bad}, nil, nil); got != PeerDiffers {
		t.Fatalf("a lasting difference: %q", got)
	}
	has := func() bool {
		return slices.ContainsFunc(d.Problems(time.Now()), func(p string) bool { return strings.Contains(p, "differs from n2") })
	}
	if !has() {
		t.Fatalf("not reported: %q", d.Problems(time.Now()))
	}
	if got := script([]StateResp{{}}, errors.New("down")); got != PeerDiffers || !has() {
		t.Fatalf("no answer must not take a difference back: %q", got)
	}
	if got := script([]StateResp{good}, nil); got != PeerSame || has() {
		t.Fatalf("equal again: %q, %q", got, d.Problems(time.Now()))
	}
	if got := script([]StateResp{{}}, ErrNoStateRoute); got != PeerOlder || has() {
		t.Fatalf("older peer: %q", got)
	}
}

func TestHTTPTransport_StateNamesAnOlderPeer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	tr := &HTTPTransport{Client: srv.Client(), Scheme: "http", Addr: func(string) (string, bool) { return srv.Listener.Addr().String(), true }}
	if _, err := tr.State(context.Background(), "n2", StateReq{}); !errors.Is(err, ErrNoStateRoute) {
		t.Fatalf("got %v", err)
	}
}

func TestDriver_SelfCheckLoopStopsWithTheDriver(t *testing.T) {
	l := newLive(t, "n1")
	l.start("n1")
	_, ln := l.waitLeader("")
	ln.drv.StartSelfCheck(CheckOptions{CompareAfter: time.Millisecond, CompareEvery: time.Millisecond, VerifyAfter: time.Millisecond, VerifyEvery: time.Millisecond})
	deadline := time.Now().Add(5 * time.Second)
	for ln.drv.CheckStatus().DataAt == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the loop never checked")
		}
		time.Sleep(time.Millisecond)
	}
	ln.drv.Stop()
}

func TestDriver_LogsElectionRoundsWithoutFlooding(t *testing.T) {
	l := newLive(t, "n1")
	l.start("n1")
	_, ln := l.waitLeader("")
	ln.drv.Stop()
	var lines int
	d := NewDriver(ln.n, &flakyTransport{}, DriverConfig{Log: func(string, ...any) { lines++ }})
	start := time.Unix(10_000, 0)
	for i := range 100 {
		d.noteTerm(uint64(100+i), start.Add(time.Duration(i)*time.Second))
	}
	if lines != 10 {
		t.Fatalf("100 rounds in 100 s gave %d lines", lines)
	}
}
