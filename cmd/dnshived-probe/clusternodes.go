// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"slices"
	"sync"
	"time"

	"dnshived/internal/probehelper"
)

const clusterNodesFollowEvery = time.Minute

// nodeReport is one core's answer: its own role and the cores it lists (itself and the peers it reaches).
type nodeReport struct {
	Role  string
	Nodes []ClusterNode
}

var reportedNodes struct {
	mu     sync.Mutex
	byRole map[string]nodeReport
}

func rememberNodeReport(r probeConfigResponse) {
	if !isCoreRole(r.Role) || len(r.ClusterNodes) == 0 {
		return
	}
	reportedNodes.mu.Lock()
	defer reportedNodes.mu.Unlock()
	if reportedNodes.byRole == nil {
		reportedNodes.byRole = map[string]nodeReport{}
	}
	reportedNodes.byRole[r.Role] = nodeReport{Role: r.Role, Nodes: slices.Clone(r.ClusterNodes)}
}

func takeNodeReports() []nodeReport {
	reportedNodes.mu.Lock()
	defer reportedNodes.mu.Unlock()
	out := make([]nodeReport, 0, len(reportedNodes.byRole))
	for _, r := range reportedNodes.byRole {
		out = append(out, r)
	}
	reportedNodes.byRole = nil
	return out
}

// mergeClusterNodes returns have with the cores' reports applied. A core's own entry sets its role's address; a peer
// entry fills a role only when no core reported that role itself and every report naming it agrees. Entries are never
// removed, so a core that is down right now stays in the list.
func mergeClusterNodes(have []ClusterNode, reports []nodeReport) (next []ClusterNode, changed bool) {
	want := map[string]ClusterNode{}
	conflict := map[string]bool{}
	for _, r := range reports {
		for _, n := range r.Nodes {
			if n.Name == r.Role && n.Addr != "" {
				want[n.Name] = n
			}
		}
	}
	peerSeen := map[string]ClusterNode{}
	for _, r := range reports {
		for _, n := range r.Nodes {
			if n.Name == r.Role || !isCoreRole(n.Name) || n.Addr == "" {
				continue
			}
			if _, own := want[n.Name]; own {
				continue
			}
			if prev, ok := peerSeen[n.Name]; ok && prev != n {
				conflict[n.Name] = true
			}
			peerSeen[n.Name] = n
		}
	}
	for name, n := range peerSeen {
		if !conflict[name] {
			want[name] = n
		}
	}
	next = slices.Clone(have)
	for i, n := range next {
		if w, ok := want[n.Name]; ok {
			if w != n {
				next[i] = w
				changed = true
			}
			delete(want, n.Name)
		}
	}
	added := make([]string, 0, len(want))
	for name := range want {
		added = append(added, name)
	}
	slices.Sort(added)
	for _, name := range added {
		next = append(next, want[name])
		changed = true
	}
	return next, changed
}

// runClusterNodesFollow keeps cluster_nodes in probe.json in line with what the cores report and restarts to apply a
// change (the same path as a cluster_nodes update through the API).
func runClusterNodesFollow(cfg *ProbeConfig, cfgPath string) {
	if cfg.ProbeHelperSocket == "" {
		return
	}
	var lastErr string
	for range time.Tick(clusterNodesFollowEvery) {
		next, changed := mergeClusterNodes(cfg.ClusterNodes, takeNodeReports())
		if !changed {
			continue
		}
		if err := writeClusterNodes(cfgPath, cfg.ProbeHelperSocket, next); err != nil {
			if err.Error() != lastErr {
				log.Printf("[PROBE:NODES] cluster node list not updated: %v", err)
				lastErr = err.Error()
			}
			continue
		}
		log.Printf("[PROBE:NODES] cluster node list %s -> %s as the cores report it, restarting to apply", nodeList(cfg.ClusterNodes), nodeList(next))
		if _, err := probehelper.NewClient(cfg.ProbeHelperSocket).RestartSelf(); err != nil {
			log.Printf("[PROBE:NODES] restart after the update: %v", err)
		}
		return
	}
}

func writeClusterNodes(cfgPath, helperSocket string, nodes []ClusterNode) error {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	var current ProbeConfig
	if err := json.Unmarshal(raw, &current); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	current.ClusterNodes = nodes
	data, err := json.MarshalIndent(&current, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := probehelper.NewClient(helperSocket).WriteConfig(append(data, '\n')); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}

func nodeList(nodes []ClusterNode) string {
	s := make([]string, 0, len(nodes))
	for _, n := range nodes {
		s = append(s, n.Name+"="+n.Addr)
	}
	return fmt.Sprint(s)
}
