// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dnshived/internal/agent"
	"dnshived/internal/cluster"
	"dnshived/internal/dbkeys"
	"dnshived/internal/dhcprelay"
	"dnshived/internal/dhcpserver"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/dnsstore"
	"dnshived/internal/dnsstore/vfs"
	"dnshived/internal/leasesvc"
	"dnshived/internal/loglevel"
	"dnshived/internal/tlspin"
)

const (
	leaseStoreEnableFile = "/etc/dnshived/lease-store.enable"
	leaseReplPrefix      = "/internal/leaserepl"
	leaseProposePath     = "/internal/leases/propose"
	leaseTokenHeader     = "X-Leases-Token"
	leaseOrigin          = 2
	leaseRowsPerRound    = 2000
	leaseIdleRound       = 500 * time.Millisecond
	leaseRetryRound      = 2 * time.Second
	leaseHealthyAfter    = 30 * time.Second
	leaseUnhealthyAfter  = 60 * time.Second
	maxLeaseProposeBody  = 32 << 20
)

var leaseStore atomic.Pointer[leaseRuntime]

type leaseRuntime struct {
	store  *dnsstore.Store
	node   *dnsrepl.Node
	drv    *dnsrepl.Driver
	token  string
	scheme string
	client *http.Client
	addrOf func(role string) (string, bool)
	kick   chan struct{}
	gateMu sync.Mutex
	rounds leaseRounds
	relay  string
	ag     *agent.Agent

	leaderSeen   time.Time
	leaderMissed time.Time
	healthy      atomic.Bool
	lastErr      atomic.Value

	imp  leaseImport
	held heldCache
}

type leaseProposeRequest struct {
	Writes []dhcpserver.OutboxOp `json:"writes"`
}

type leaseProposeAnswer struct {
	Rev       uint64        `json:"rev"`
	Accepted  []dnsstore.ID `json:"accepted,omitempty"`
	Conflicts []dnsstore.ID `json:"conflicts,omitempty"`
	Code      string        `json:"code,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// leaseStoreEnabled: the own DHCP server keeps its leases there, so a cluster serving without dnsmasq needs it.
func leaseStoreEnabled() bool {
	if c := currentConfig.Load(); leasePrepare.Load() || c != nil && c.OwnServers {
		return true
	}
	_, err := os.Stat(leaseStoreEnableFile)
	return err == nil
}

func leaseStoreIdentity(psk string) (keys dnsstore.Keys, id dnsstore.ID, token string) {
	s := dbkeys.Derive("", psk).Leases
	return s.Keys(), s.StoreID(), s.Token
}

func leaseStoreStatus() map[string]any {
	l := leaseStore.Load()
	if l == nil {
		return nil
	}
	errText, _ := l.lastErr.Load().(string)
	return map[string]any{
		"role":         l.node.Role().String(),
		"leader":       l.node.Leader(),
		"term":         l.node.Term(),
		"rev":          l.store.View().Rev(),
		"commit_index": l.store.CommitIndex(),
		"leases":       l.store.View().CountOf(dhcpserver.RowLease),
		"conflicts":    l.store.View().CountOf(dhcpserver.RowConflict),
		"healthy":      l.healthy.Load(),
		"ready":        leasesReady(),
		"last_error":   errText,
		"import":       l.importStatus(),
	}
}

// startLeaseStore opens the replicated DHCP lease store as soon as it is wanted: at once, or when own_servers is
// switched on while the daemon runs.
func startLeaseStore(mux *http.ServeMux, ag *agent.Agent, observer *cluster.Observer, trusted []string) {
	ctx, cancel := context.WithCancel(context.Background())
	var loops sync.WaitGroup
	var mu sync.Mutex // held while the store opens, so that shutdown does not pass a half open one
	persistStoppers = append(persistStoppers, func() {
		cancel()
		mu.Lock()
		defer mu.Unlock()
		waitAtMost(&loops, 5*time.Second)
		if l := leaseStore.Load(); l != nil {
			l.drv.Stop()
		}
	})
	open := func() {
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() == nil {
			openLeaseStore(ctx, &loops, mux, ag, observer, trusted)
		}
	}
	if leaseStoreEnabled() {
		open()
		return
	}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for !leaseStoreEnabled() {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		open()
	}()
}

func openLeaseStore(ctx context.Context, loops *sync.WaitGroup, mux *http.ServeMux, ag *agent.Agent, observer *cluster.Observer, trusted []string) {
	cfg := currentConfig.Load()
	if cfg.PSK == "" || !isCoreRole(cfg.Role) {
		loglevel.Warnf("[LEASESTORE:ERROR] the lease store needs a cluster key and a core role; it stays off")
		return
	}
	dk, err := databaseKeys(cfg)
	if err != nil {
		loglevel.Warnf("[LEASESTORE:ERROR] database keys: %v", err)
		return
	}
	keys, storeID, token := dk.Leases.Keys(), dk.Leases.StoreID(), dk.Leases.Token
	dir := filepath.Join(dataDir(cfg), "leasestore")
	st, err := dnsstore.Open(dir, dnsstore.Options{Keys: keys, Create: true, StoreID: storeID})
	if err != nil {
		loglevel.Warnf("[LEASESTORE:ERROR] open %s: %v", dir, err)
		return
	}
	if r := st.Recovery(); r.Repaired() {
		loglevel.Warnf("[LEASESTORE:RECOVERED] %s: the end of the log was damaged (power loss or crash) and was cut; the other cores fill in what is missing: %s", dir, r)
	}
	ids := dnsVoters(cfg)
	var peers []string
	self := false
	for _, id := range ids {
		if id == cfg.Role {
			self = true
		} else {
			peers = append(peers, id)
		}
	}
	if !self {
		loglevel.Warnf("[LEASESTORE:ERROR] this node's role %q is not one of the cluster's voters %v; the lease store stays off", cfg.Role, ids)
		_ = st.Close()
		return
	}
	node, err := dnsrepl.New(dnsrepl.Config{ID: cfg.Role, Peers: peers, Membership: dnsMembership(ids), Majority: storeMajority}, st, vfs.OS{}, dir)
	if err != nil {
		loglevel.Warnf("[LEASESTORE:ERROR] replication: %v", err)
		_ = st.Close()
		return
	}
	scheme := "http"
	client := &http.Client{Timeout: proposeWait, Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext}}
	if cfg.TLSEnabled() {
		scheme = "https"
		client.Transport.(*http.Transport).TLSClientConfig = tlspin.Config()
	}
	if ag != nil {
		ag.SetLeaseStoreOn()
	}
	l := &leaseRuntime{store: st, node: node, token: token, scheme: scheme, client: client, kick: make(chan struct{}, 1), relay: dhcprelay.DefaultLeaseSocket, ag: ag}
	l.addrOf = func(role string) (string, bool) {
		if role == cfg.Role {
			return cfg.ListenAddr(), true
		}
		ok, addr := observer.RoleReachable(role)
		return addr, ok && addr != ""
	}
	l.drv = dnsrepl.NewDriver(node, &dnsrepl.HTTPTransport{Client: client, Scheme: scheme, Token: token, Addr: l.addrOf, Prefix: leaseReplPrefix}, dnsrepl.DriverConfig{
		Permit:   func() bool { return true },
		OnCommit: l.poke,
		Log:      func(f string, a ...any) { loglevel.Infof("[LEASESTORE] "+f, a...) },
	})
	allow := peerAllow(observer, trusted)
	l.drv.RoutesAt(mux, leaseReplPrefix, token, allow)
	mux.HandleFunc("POST "+leaseProposePath, l.handlePropose(allow))
	leaseStore.Store(l)
	watchReplica("lease store", l.drv)
	l.drv.Start()
	for _, loop := range []func(context.Context){l.syncLoop, l.importLoop, l.feedAgentLoop} {
		loops.Add(1)
		go func() {
			defer loops.Done()
			loop(ctx)
		}()
	}
	loglevel.Infof("[LEASESTORE:START] lease store open at revision %d (voters %v)", st.View().Rev(), ids)
}

func (l *leaseRuntime) poke() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

func (l *leaseRuntime) noteErr(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if prev, _ := l.lastErr.Load().(string); prev != msg {
		l.lastErr.Store(msg)
		if msg != "" {
			loglevel.Warnf("[LEASESTORE:ERROR] %s", msg)
		}
	}
}

// updateHealth tells the agent whether leases replicate: a leader seen for 30 s turns it on, no leader for 60 s
// turns it off. Only then may locally answered scopes run on several cores.
func (l *leaseRuntime) updateHealth(now time.Time) {
	if l.node.Leader() != "" {
		l.leaderMissed = time.Time{}
		if l.leaderSeen.IsZero() {
			l.leaderSeen = now
		}
	} else {
		l.leaderSeen = time.Time{}
		if l.leaderMissed.IsZero() {
			l.leaderMissed = now
		}
	}
	healthy := l.healthy.Load()
	switch {
	case !healthy && !l.leaderSeen.IsZero() && now.Sub(l.leaderSeen) >= leaseHealthyAfter:
		healthy = true
	case healthy && !l.leaderMissed.IsZero() && now.Sub(l.leaderMissed) >= leaseUnhealthyAfter:
		healthy = false
	}
	if healthy != l.healthy.Load() {
		l.healthy.Store(healthy)
		loglevel.Infof("[LEASESTORE] lease replication healthy: %v", healthy)
		if l.ag != nil {
			l.ag.SetLeaseSync(healthy)
		}
	}
}

// syncLoop runs sync rounds with the local relay: acks of the last proposals and committed rows go to the
// relay, its unconfirmed writes come back and are proposed.
func (l *leaseRuntime) syncLoop(ctx context.Context) {
	var have uint64
	var accepted, conflicts []dnsstore.ID
	start := time.Now()
	for ctx.Err() == nil {
		l.updateHealth(time.Now())
		v := l.store.View()
		rows, head := leasesvc.Since(v, have, leaseRowsPerRound)
		rows, head = committedOnly(rows, head, l.store.CommitIndex())
		round := l.rounds.begin()
		resp, err := l.callRelay(dhcpserver.ExchangeIn{Accepted: accepted, Conflicts: conflicts, Rows: rows, Head: head, After: have})
		if err == nil {
			l.rounds.finish(round, resp)
		}
		if err != nil || !resp.Active {
			if err != nil && relayStarting(err) && (time.Since(start) < relayStartGrace || l.ag != nil && l.ag.RelayIdle()) {
				loglevel.Debugf("[LEASESTORE] the relay's lease socket is not up yet: %v", err)
			} else if err != nil {
				l.noteErr(fmt.Errorf("lease sync with the relay: %w", err))
			}
			l.wait(ctx, leaseRetryRound)
			have = 0
			continue
		}
		have = resp.Out.Have
		accepted, conflicts = nil, nil
		if len(resp.Out.Outbox) > 0 {
			ans, err := l.propose(resp.Out.Outbox)
			l.noteErr(err)
			if err != nil {
				l.wait(ctx, leaseRetryRound)
				continue
			}
			l.rounds.noteAcked(ans.Rev)
			accepted, conflicts = ans.Accepted, ans.Conflicts
			continue
		}
		l.noteErr(nil)
		if have < l.store.CommitIndex() {
			continue
		}
		l.wait(ctx, leaseIdleRound)
	}
}

func (l *leaseRuntime) wait(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-l.kick:
	case <-t.C:
	}
}

// committedOnly drops rows above the commit index, so a relay never sees a write the cluster may still lose.
func committedOnly(rows []dhcpserver.RemoteRow, head, commit uint64) ([]dhcpserver.RemoteRow, uint64) {
	for i, r := range rows {
		if r.Rev > commit {
			if i == 0 {
				return nil, min(head, commit)
			}
			return rows[:i], rows[i-1].Rev
		}
	}
	return rows, min(head, commit)
}

func (l *leaseRuntime) callRelay(in dhcpserver.ExchangeIn) (dhcprelay.LeaseSyncReply, error) {
	conn, err := net.DialTimeout("unix", l.relay, time.Second)
	if err != nil {
		return dhcprelay.LeaseSyncReply{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(conn).Encode(dhcprelay.LeaseSyncRequest{Command: "sync", In: in}); err != nil {
		return dhcprelay.LeaseSyncReply{}, err
	}
	var resp dhcprelay.LeaseSyncReply
	if err := json.NewDecoder(io.LimitReader(conn, maxLeaseProposeBody)).Decode(&resp); err != nil {
		return dhcprelay.LeaseSyncReply{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// propose sends writes through the gate at the leader (here, or forwarded).
func (l *leaseRuntime) propose(writes []dhcpserver.OutboxOp) (leaseProposeAnswer, error) {
	if l.node.Role() == dnsrepl.Leader {
		return l.gateAndCommit(writes)
	}
	return l.forward(writes)
}

func (l *leaseRuntime) gateAndCommit(writes []dhcpserver.OutboxOp) (leaseProposeAnswer, error) {
	l.gateMu.Lock()
	defer l.gateMu.Unlock()
	o := leasesvc.Gate(l.store.View(), writes, time.Now().UnixMilli())
	ans := leaseProposeAnswer{Accepted: o.Accepted, Conflicts: o.Conflicts, Rev: l.store.View().Rev()}
	if len(o.Ops) == 0 {
		return ans, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), proposeWait)
	defer cancel()
	rev, err := l.drv.Propose(ctx, dnsstore.Batch{Origin: leaseOrigin, Author: "dhcp", TimeMs: time.Now().UnixMilli(), Ops: o.Ops})
	if err != nil {
		return leaseProposeAnswer{}, fmt.Errorf("commit %d lease writes: %w", len(o.Ops), err)
	}
	ans.Rev = rev
	return ans, nil
}

func (l *leaseRuntime) forward(writes []dhcpserver.OutboxOp) (leaseProposeAnswer, error) {
	var leader, addr string
	for wait := time.Now().Add(leaderWait); ; {
		var ok bool
		leader = l.node.Leader()
		if addr, ok = l.addrOf(leader); leader != "" && ok {
			break
		}
		if time.Now().After(wait) {
			return leaseProposeAnswer{}, errors.New("no core leads the lease store right now")
		}
		time.Sleep(25 * time.Millisecond)
	}
	body, err := json.Marshal(leaseProposeRequest{Writes: writes})
	if err != nil {
		return leaseProposeAnswer{}, err
	}
	req, err := http.NewRequest(http.MethodPost, l.scheme+"://"+addr+leaseProposePath, bytes.NewReader(body))
	if err != nil {
		return leaseProposeAnswer{}, err
	}
	req.Header.Set(leaseTokenHeader, l.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client.Do(req)
	if err != nil {
		return leaseProposeAnswer{}, fmt.Errorf("send lease writes to %s: %w", leader, err)
	}
	defer resp.Body.Close()
	var ans leaseProposeAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxLeaseProposeBody)).Decode(&ans); err != nil {
		return leaseProposeAnswer{}, fmt.Errorf("answer of %s (%d): %w", leader, resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		return leaseProposeAnswer{}, fmt.Errorf("%s refused the lease writes: %s", leader, ans.Error)
	}
	return ans, nil
}

func (l *leaseRuntime) handlePropose(allow func(*http.Request) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allow(r) || subtle.ConstantTimeCompare([]byte(r.Header.Get(leaseTokenHeader)), []byte(l.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var req leaseProposeRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLeaseProposeBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, leaseProposeAnswer{Error: "bad request: " + err.Error()})
			return
		}
		if l.node.Role() != dnsrepl.Leader {
			writeJSON(w, http.StatusConflict, leaseProposeAnswer{Code: "not_leader", Error: "this core does not lead the lease store"})
			return
		}
		ans, err := l.gateAndCommit(req.Writes)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, leaseProposeAnswer{Error: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, ans)
	}
}

// relayStartGrace is how long after the daemon starts a missing relay socket is the relay still starting, not an error.
const relayStartGrace = time.Minute

func relayStarting(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)
}
