// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"
)

const probeNodesCheckEvery = 2 * time.Minute

type probeNodesStatus struct {
	ClusterNodes *[]probeClusterNodePatch `json:"cluster_nodes"`
}

// probeNodesDiffer reports why a probe host's cluster node list needs the current cores: a core missing or under
// another address. Extra entries alone are no reason.
func probeNodesDiffer(have, want []probeClusterNodePatch) string {
	byName := make(map[string]probeClusterNodePatch, len(have))
	for _, n := range have {
		byName[n.Name] = n
	}
	for _, w := range want {
		h, ok := byName[w.Name]
		switch {
		case !ok:
			return w.Name + " missing"
		case h.Addr != w.Addr || h.TLS != w.TLS:
			return fmt.Sprintf("%s at %s, now %s", w.Name, h.Addr, w.Addr)
		}
	}
	return ""
}

func coreNodePatches(cfg *WebConfig) []probeClusterNodePatch {
	var out []probeClusterNodePatch
	for _, n := range nodesIncludingSelf(cfg) {
		if isCoreRole(n.Name) && n.Addr != "" {
			out = append(out, probeClusterNodePatch{Name: n.Name, Addr: n.Addr, TLS: n.TLS})
		}
	}
	return out
}

// runProbeNodesCheck brings each probe host's cluster node list up to date when it no longer matches the cores, so a
// probe that still names a replaced core (and reaches none) is not left stuck. Probe hosts too old to report the list
// are left alone.
func runProbeNodesCheck(ctx context.Context, ref *configRef) {
	t := time.NewTicker(probeNodesCheckEvery)
	defer t.Stop()
	lastErr := map[string]string{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cfg := ref.Load()
		want := coreNodePatches(cfg)
		if len(want) == 0 {
			continue
		}
		for _, p := range cfg.ProbeHosts {
			var st probeNodesStatus
			code, err := doGet(httpClient, p, "/api/v1/status", &st)
			if err != nil || code != http.StatusOK || st.ClusterNodes == nil {
				continue
			}
			why := probeNodesDiffer(*st.ClusterNodes, want)
			if why == "" {
				delete(lastErr, p.Name)
				continue
			}
			if err := pushProbeHostClusterNodes(p, want); err != nil {
				if lastErr[p.Name] != err.Error() {
					log.Printf("[PROBE:NODES] %s's cluster node list is out of date (%s); update failed: %v", p.Name, why, err)
					lastErr[p.Name] = err.Error()
				}
				continue
			}
			delete(lastErr, p.Name)
			log.Printf("[PROBE:NODES] %s's cluster node list was out of date (%s); sent the current cores", p.Name, why)
		}
	}
}
