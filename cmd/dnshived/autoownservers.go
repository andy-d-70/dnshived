// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/activation"
	"dnshived/internal/agent"
	"dnshived/internal/auth"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/datastore"
	"dnshived/internal/desired"
	"dnshived/internal/dnsrepl"
	"dnshived/internal/loglevel"
)

// A cluster upgraded from a release with dnsmasq switches own_servers on by itself: first every core copies
// dnsmasq's leases into the lease store while dnsmasq still serves, then the lease store's leader commits the
// setting. An operator who switches it off again is remembered (keep_dnsmasq).

const (
	autoOwnServersEvery  = 30 * time.Second
	leaseReadyTimeout    = 3 * time.Second
	autoOwnServersAuthor = "dnshived (dnsmasq switch-off)"
)

// leasePrepare: every core can take over dnsmasq's leases, so this core keeps a copy of them.
var leasePrepare atomic.Bool

// ownServersLeasesGuard names the cores that have not copied dnsmasq's leases yet; installed by main.
var ownServersLeasesGuard func() []string

// leasesReady says whether this core's copy of dnsmasq's leases is complete.
func leasesReady() bool {
	l := leaseStore.Load()
	if l == nil || !l.healthy.Load() {
		return false
	}
	l.imp.mu.Lock()
	defer l.imp.mu.Unlock()
	return !l.imp.at.IsZero() && l.imp.err == ""
}

// coresWithoutLeases asks every peer; a peer that does not answer, or does not say, is not ready.
func coresWithoutLeases(client *http.Client, cfg *config.Cluster, selfReady bool) []string {
	scheme := "http"
	if cfg.TLSEnabled() {
		scheme = "https"
	}
	token := anyAPIToken(cfg.APITokens)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var waiting []string
	if !selfReady {
		waiting = append(waiting, "this core")
	}
	for _, addr := range cfg.Peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := peerLeasesReady(client, scheme+"://"+addr+"/api/v1/status", token); err != nil || !ok {
				mu.Lock()
				defer mu.Unlock()
				waiting = append(waiting, addr)
			}
		}()
	}
	wg.Wait()
	slices.Sort(waiting)
	return waiting
}

func peerLeasesReady(client *http.Client, url, token string) (ready bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), leaseReadyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("status %d", resp.StatusCode)
	}
	var st struct {
		LeaseStore struct {
			Ready bool `json:"ready"`
		} `json:"lease_store"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&st)
	return st.LeaseStore.Ready, err
}

type autoOwnServers struct {
	versions func() activation.Result
	leader   func() (bool, string) // whether this core commits, or why no core can yet
	commit   func() error
	event    func(string)
	last     string
}

// step takes the switch as far as it can go now and says what it waits for ("" = nothing to do or done).
func (s *autoOwnServers) step(cfg *config.Cluster) string {
	if cfg == nil || cfg.OwnServers || !isCoreRole(cfg.Role) {
		return ""
	}
	if res := s.versions(); !res.Active {
		return versionBlockers(res)
	}
	leasePrepare.Store(true)
	if cfg.KeepDnsmasq {
		return ""
	}
	if leads, why := s.leader(); !leads {
		return why
	}
	if err := s.commit(); err != nil {
		return err.Error()
	}
	s.event("own_servers switched on: the cores now serve DHCP and DNS themselves, dnsmasq stops")
	return ""
}

func (s *autoOwnServers) run(ctx context.Context) {
	t := time.NewTicker(autoOwnServersEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		why := s.step(currentConfig.Load())
		if why != "" && why != s.last {
			loglevel.Infof("[OWNSERVERS:WAIT] dnsmasq stays for now: %s", why)
		}
		s.last = why
	}
}

// commitOwnServers switches own_servers on through the configuration journal, like an operator's commit.
func commitOwnServers(cfgPath string, ag *agent.Agent, engine *desired.Engine, authMw *auth.Middleware) error {
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	j := cfgJournal.Load()
	if j == nil {
		return errors.New("the configuration journal is not running")
	}
	before, err := datastore.Load(cfgPath)
	if err != nil {
		return err
	}
	next, err := datastore.Load(cfgPath)
	if err != nil {
		return err
	}
	if next.OwnServers || next.KeepDnsmasq {
		return nil
	}
	if _, _, staged, err := j.candidateLocked(dataDir(next)); err != nil {
		return err
	} else if staged {
		return errors.New("changes are staged: commit or discard them first")
	}
	next.OwnServers = true
	if result := next.ValidateExtended(); !result.OK() {
		return fmt.Errorf("the configuration does not validate: %s", strings.Join(result.Errors, "; "))
	}
	if err := checkOwnServers(before, next); err != nil {
		return err
	}
	if err := j.saveThroughJournal(before, next, autoOwnServersAuthor); err != nil {
		return err
	}
	saved, err := datastore.Load(cfgPath)
	if err != nil {
		return err
	}
	currentConfig.Store(saved)
	applyLiveConfig(saved, false, ag, engine, authMw)
	return nil
}

func startAutoOwnServers(ctx context.Context, cfgPath string, ag *agent.Agent, observer *cluster.Observer, engine *desired.Engine, authMw *auth.Middleware, event func(string)) {
	client := &http.Client{Transport: clusterStatusHTTPClient.Transport, CheckRedirect: clusterStatusHTTPClient.CheckRedirect}
	ownServersLeasesGuard = func() []string {
		return coresWithoutLeases(client, currentConfig.Load(), leasesReady())
	}
	s := &autoOwnServers{
		versions: func() activation.Result { return evaluateActivation(observer, activation.OwnServersAutoVersion) },
		leader: func() (bool, string) {
			l := leaseStore.Load()
			switch {
			case l == nil:
				return false, "the lease store is not open yet"
			case !l.healthy.Load():
				return false, "the lease store has no leader yet"
			}
			return l.node.Role() == dnsrepl.Leader, ""
		},
		commit: func() error { return commitOwnServers(cfgPath, ag, engine, authMw) },
		event:  event,
	}
	go s.run(ctx)
}
