// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"fmt"
	"slices"
	"time"

	"dnshived/internal/arbiter"
	"dnshived/internal/cluster"
	"dnshived/internal/config"
	"dnshived/internal/datastore"
	"dnshived/internal/leasesync"
	"dnshived/internal/loglevel"
)

const (
	peerHealEvery     = time.Minute
	peerHealDownAfter = 2 * time.Minute
)

// stalePeers returns the configured peers that the loop has seen unreachable for at least peerHealDownAfter. A peer
// that was never reached since the start counts too, unlike the quorum exclusion. downSince is updated in place.
func stalePeers(peers []string, states []cluster.PeerState, downSince map[string]time.Time, now time.Time) []string {
	var stale []string
	for _, ps := range states {
		if !slices.Contains(peers, ps.Addr) || ps.Reachable {
			delete(downSince, ps.Addr)
			continue
		}
		since, ok := downSince[ps.Addr]
		if !ok {
			downSince[ps.Addr] = now
			continue
		}
		if now.Sub(since) >= peerHealDownAfter {
			stale = append(stale, ps.Addr)
		}
	}
	slices.Sort(stale)
	return stale
}

// peerReport is what a core says about itself in its status: its cluster, its role and every peer it lists.
type peerReport struct {
	ClusterID string
	Role      string
	Peers     []string
}

func reportFromStatus(st map[string]any) peerReport {
	r := peerReport{}
	r.ClusterID, _ = st["cluster_id"].(string)
	r.Role, _ = st["role"].(string)
	for _, key := range []string{"peers_visible", "peers_unreachable"} {
		list, _ := st[key].([]any)
		for _, v := range list {
			if s, ok := v.(string); ok && s != "" && !slices.Contains(r.Peers, s) {
				r.Peers = append(r.Peers, s)
			}
		}
	}
	return r
}

func listsHost(peers []string, addr string) bool {
	h := hostOnly(addr)
	return slices.ContainsFunc(peers, func(p string) bool { return hostOnly(p) == h })
}

// choosePeerHeal picks the one peer-list entry to exchange, or says why none. answering holds the reports of the
// configured peers that answered; ask fetches the report of an address that is not configured yet.
func choosePeerHeal(cfg *config.Cluster, selfRole string, stale []string, states []cluster.PeerState, answering map[string]peerReport, ask func(addr string) (peerReport, error)) (oldAddr, newAddr, why string) {
	lastRole := map[string]string{}
	for _, ps := range states {
		if ps.Identity != nil {
			lastRole[ps.Addr] = ps.Identity.Role
		}
	}
	if len(stale) == 0 {
		return "", "", ""
	}
	if len(stale) > 1 {
		return "", "", fmt.Sprintf("%d peers unreachable (%v); only one entry is exchanged at a time, and only with a majority answering", len(stale), stale)
	}
	takenRoles := map[string]bool{selfRole: true}
	votes := map[string]int{}
	for addr, r := range answering {
		if r.ClusterID != cfg.ClusterID {
			continue
		}
		takenRoles[r.Role] = true
		for _, p := range r.Peers {
			if hostOnly(p) == hostOnly(cfg.ControlAddr) || listsHost(cfg.Peers, p) || p == addr {
				continue
			}
			votes[p]++
		}
	}
	if len(answering) == 0 {
		return "", "", "no configured peer answers; nothing to compare with"
	}
	var candidates []string
	for addr, n := range votes {
		if n*2 > len(answering) {
			candidates = append(candidates, addr)
		}
	}
	slices.Sort(candidates)
	if len(candidates) != 1 {
		if len(candidates) == 0 {
			return "", "", fmt.Sprintf("peer %s is unreachable, but the other cores list no new address for it", stale[0])
		}
		return "", "", fmt.Sprintf("peer %s is unreachable and the other cores list several new addresses %v; a person decides", stale[0], candidates)
	}
	cand := candidates[0]
	r, err := ask(cand)
	if err != nil {
		return "", "", fmt.Sprintf("candidate %s for unreachable peer %s does not answer: %v", cand, stale[0], err)
	}
	switch {
	case r.ClusterID != cfg.ClusterID:
		return "", "", fmt.Sprintf("candidate %s belongs to another cluster", cand)
	case !isCoreRole(r.Role):
		return "", "", fmt.Sprintf("candidate %s is not a core (role %q)", cand, r.Role)
	case takenRoles[r.Role]:
		return "", "", fmt.Sprintf("candidate %s reports role %s, which a reachable core already holds", cand, r.Role)
	case lastRole[stale[0]] != "" && lastRole[stale[0]] != r.Role:
		return "", "", fmt.Sprintf("candidate %s reports role %s, but unreachable peer %s was %s", cand, r.Role, stale[0], lastRole[stale[0]])
	case !listsHost(r.Peers, cfg.ControlAddr):
		return "", "", fmt.Sprintf("candidate %s does not list this core as its peer", cand)
	}
	return stale[0], cand, ""
}

// healPeerInConfig exchanges oldAddr for newAddr in the peer list and the trusted hosts in one save. It is refused only
// for validation errors the exchange itself adds: an older error elsewhere (repaired by its own path) must not keep
// the membership split.
func healPeerInConfig(cfgPath, oldAddr, newAddr string) (hosts []string, err error) {
	cfgWriteMu.Lock()
	defer cfgWriteMu.Unlock()
	current, err := datastore.Load(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("load current config: %w", err)
	}
	i := slices.Index(current.Peers, oldAddr)
	if i < 0 || slices.Contains(current.Peers, newAddr) {
		return nil, fmt.Errorf("peer list changed meanwhile")
	}
	before := current.ValidateExtended().Errors
	current.Peers = slices.Clone(current.Peers)
	current.Peers[i] = newAddr
	oldHost, newHost := hostOnly(oldAddr), hostOnly(newAddr)
	hosts = slices.DeleteFunc(slices.Clone(current.TrustedHosts), func(h string) bool {
		return h == oldHost && !slices.Contains(memberHosts(current), h)
	})
	if !slices.Contains(hosts, newHost) {
		hosts = append(hosts, newHost)
	}
	current.TrustedHosts = hosts
	if added := slices.DeleteFunc(current.ValidateExtended().Errors, func(e string) bool { return slices.Contains(before, e) }); len(added) > 0 {
		return nil, fmt.Errorf("updated config failed validation: %v", added)
	}
	if err := datastore.Save(cfgPath, current); err != nil {
		return nil, fmt.Errorf("save: %w", err)
	}
	currentConfig.Store(current)
	return hosts, nil
}

// runPeerHeal repairs, once a minute, a peer-list entry that still names a replaced core.
func runPeerHeal(ctx context.Context, cfgPath, selfRole string, observer *cluster.Observer, arbiterMgr *arbiter.Manager, leaseSyncHandler *leasesync.Handler) {
	t := time.NewTicker(peerHealEvery)
	defer t.Stop()
	downSince := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cfg := currentConfig.Load()
		if cfg == nil || len(cfg.Peers) == 0 {
			continue
		}
		scheme := "http"
		if cfg.TLSEnabled() {
			scheme = "https"
		}
		token := anyAPIToken(cfg.APITokens)
		ask := func(addr string) (peerReport, error) {
			e := fetchPeerStatus(scheme, addr, token)
			if e.Error != "" {
				return peerReport{}, fmt.Errorf("%s", e.Error)
			}
			return reportFromStatus(e.Status), nil
		}
		states := observer.Snapshot()
		stale := stalePeers(cfg.Peers, states, downSince, time.Now())
		if len(stale) == 0 {
			continue
		}
		answering := map[string]peerReport{}
		for _, ps := range states {
			if !ps.Reachable || !slices.Contains(cfg.Peers, ps.Addr) {
				continue
			}
			if r, err := ask(ps.Addr); err == nil {
				answering[ps.Addr] = r
			}
		}
		oldAddr, newAddr, why := choosePeerHeal(cfg, selfRole, stale, states, answering, ask)
		if why != "" {
			loglevel.InfoOnChange("peerheal", why, "[CLUSTER:PEERHEAL] peer list not repaired: %s", why)
		}
		if oldAddr == "" {
			continue
		}
		hosts, err := healPeerInConfig(cfgPath, oldAddr, newAddr)
		if err != nil {
			loglevel.Warnf("[CLUSTER:PEERHEAL] exchanging peer %s for %s: %v", oldAddr, newAddr, err)
			continue
		}
		applyLivePeerSwap(observer, oldAddr, newAddr)
		applyLiveTrustedHosts(cfgPath, hosts, observer, arbiterMgr, leaseSyncHandler)
		loglevel.Infof("[CLUSTER:PEERHEAL] peer %s (unreachable for %s) exchanged for %s: the other cores list it and it confirms the missing role and this core", oldAddr, peerHealDownAfter, newAddr)
	}
}
