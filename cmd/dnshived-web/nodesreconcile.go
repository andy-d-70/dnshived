// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"fmt"
	"log"
	"slices"
	"time"

	"dnshived/internal/repldoc"
	"dnshived/internal/secretindex"
)

const nodesReconcileEvery = time.Minute

// clusterNodeFixes returns the core roles whose address the web's list should change to the cluster's (role ->
// address). An address counts only when every answering listed core names it as a peer and it reports the role
// itself; a role is corrected only when the list misses it or holds it at an address no answering core names.
func clusterNodeFixes(list []NodeConfig, statuses map[string]nodeStatus, roleAt func(addr string) string) map[string]string {
	var answering []nodeStatus
	for _, n := range list {
		if st, ok := statuses[n.Name]; ok && st.Role == n.Name && isCoreRole(st.Role) {
			answering = append(answering, st)
		}
	}
	if len(answering) == 0 {
		return nil
	}
	named := func(st nodeStatus, addr string) bool {
		return slices.Contains(st.PeersVisible, addr) || slices.Contains(st.PeersUnreachable, addr)
	}
	byAll := map[string]bool{}
	for _, st := range answering {
		for _, a := range append(append([]string(nil), st.PeersVisible...), st.PeersUnreachable...) {
			all := true
			for _, o := range answering {
				if o.Role != st.Role && !named(o, a) {
					all = false
					break
				}
			}
			if all {
				byAll[a] = true
			}
		}
	}
	listed := map[string]string{}
	listedAddr := map[string]bool{}
	for _, n := range list {
		listed[n.Name] = n.Addr
		listedAddr[n.Addr] = true
	}
	fixes := map[string]string{}
	for addr := range byAll {
		if listedAddr[addr] {
			continue // already in the list: no status request needed
		}
		role := roleAt(addr)
		if !isCoreRole(role) || slices.ContainsFunc(answering, func(st nodeStatus) bool { return st.Role == role }) {
			continue
		}
		if cur, ok := listed[role]; ok && (cur == addr || byAll[cur]) {
			continue
		}
		if prev, dup := fixes[role]; dup && prev != addr {
			delete(fixes, role) // two addresses claim the role: leave it to a person
			continue
		}
		fixes[role] = addr
	}
	return fixes
}

// reconcileNodesWithCluster corrects the node list from the cluster (see clusterNodeFixes).
func reconcileNodesWithCluster(ref *configRef, cfgPath string) {
	cfg := ref.Load()
	nodes := nodesIncludingSelf(cfg)
	token := nodesSharedToken(cfg)
	fixes := clusterNodeFixes(nodes, fetchStatuses(nodes), func(addr string) string {
		st, err := statusFetcher(NodeConfig{Name: "?", Addr: addr, TLS: true, AdminToken: token})
		if err != nil {
			return ""
		}
		return st.Role
	})
	if len(fixes) == 0 {
		return
	}
	next := *cfg
	next.Nodes = append([]NodeConfig(nil), cfg.Nodes...)
	for role, addr := range fixes {
		entry := NodeConfig{Name: role, Addr: addr, TLS: true, AdminToken: token}
		if i := slices.IndexFunc(next.Nodes, func(n NodeConfig) bool { return n.Name == role }); i >= 0 {
			next.Nodes[i] = entry
		} else {
			next.Nodes = append(next.Nodes, entry)
		}
	}
	if err := saveClusterNodeFixes(cfgPath, ref, cfg, &next); err != nil {
		log.Printf("[REPL] node list not corrected from the cluster (%v): %v", fixes, err)
		return
	}
	self := ""
	if nodesShared != nil {
		self = nodesShared.self()
	}
	msg := fmt.Sprintf("node list corrected from the cluster on %s: %v", self, fixes)
	log.Printf("[REPL] %s", msg)
	go auditAll(ref.Load(), "system", "nodes.reconciled", msg)
}

// saveClusterNodeFixes saves the corrected list. In strict mode the change is ordered by the cores against the
// index's current entries (the cluster is the source here, not this instance's earlier view), so a change made by
// someone else at the same moment still refuses it.
func saveClusterNodeFixes(cfgPath string, ref *configRef, old, next *WebConfig) error {
	d := nodesShared
	if d == nil || !d.strictOn() {
		return saveWebChange(cfgPath, ref, old, next)
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	before, err := d.items(old.Nodes)
	if err != nil {
		return err
	}
	after, err := d.items(next.Nodes)
	if err != nil {
		return err
	}
	keys := secretindex.Changed(before, after)
	tree, err := d.strict.getIndex()
	if err != nil {
		return fmt.Errorf("the cores' change order cannot be read: %w", err)
	}
	idx, err := secretindex.Parse(tree, d.spec.part)
	if err != nil {
		return err
	}
	var order []string
	for _, k := range keys {
		if e, ok := idx[k]; ok && !e.Deleted && e.Hash == secretindex.Hash(after[k]) {
			continue // the cores already hold exactly this entry
		}
		order = append(order, k)
	}
	if len(order) > 0 {
		es, err := secretindex.Plan(tree, d.spec.part, before, after, order, d.self(), d.strict.now(), true)
		if err != nil {
			return err
		}
		if err := d.strict.post(d.self(), es); err != nil {
			return err
		}
	}
	v, _, _, _ := d.spec.stamp(next)
	d.setStamp(next, repldoc.Meta{Version: *v + 1, UpdatedAt: stampNow(), Origin: d.self()})
	if err := saveWebConfig(cfgPath, next); err != nil {
		return err
	}
	ref.Store(next)
	if d.push != nil {
		go d.push()
	}
	return nil
}

func runNodesReconcile(ctx context.Context, ref *configRef, cfgPath string) {
	go func() {
		t := time.NewTicker(nodesReconcileEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				reconcileNodesWithCluster(ref, cfgPath)
			}
		}
	}()
}
