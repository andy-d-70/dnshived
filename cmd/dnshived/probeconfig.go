// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"time"

	"dnshived/internal/config"
	"dnshived/internal/identity"
	"dnshived/internal/loglevel"
)

// probeConfigMaxAge is how old the list of reachable cores in an answer may be.
const probeConfigMaxAge = time.Second

// probeConfigHandler serves what a probe host needs to know of every scope. The answer grows with the number of
// scopes and a probe host can ask many times at once, so all requests share one encoding.
func probeConfigHandler(cfgPath func() string, self identity.Identity, nodes func(*config.Cluster) []probeConfigNode) http.HandlerFunc {
	var cache responseCache
	return func(w http.ResponseWriter, r *http.Request) {
		path := cfgPath()
		body, err := cache.get(path, probeConfigMaxAge, time.Now(), func() ([]byte, error) {
			current, err := loadConfigShared(path)
			if err != nil {
				return nil, err
			}
			scopes := make(map[string]interface{}, len(current.Scopes))
			for name, sc := range current.Scopes {
				scopes[name] = map[string]interface{}{
					"parent":           sc.Parent,
					"vlan_id":          sc.VLANID,
					"vip":              sc.VIP,
					"node_ip":          sc.NodeIP,
					"gateway":          sc.Gateway,
					"dhcp_range":       sc.DHCPRange,
					"preferred_worker": sc.PreferredWorker,
					"dns_records":      sc.DNSRecords,
					"probe_disabled":   sc.ProbeDisabled,
				}
			}
			return json.Marshal(map[string]interface{}{
				"node_id":              self.NodeID,
				"role":                 self.Role,
				"scopes":               scopes,
				"incarnation":          self.Incarnation,
				"default_dns_checks":   current.EffectiveDefaultDNSChecks(),
				"log_level":            current.LogLevel,
				"cluster_has_upstream": current.ScopeDefaults != nil && len(current.ScopeDefaults.Upstream) > 0,
				"cluster_nodes":        nodes(current),
			})
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "load current config: " + err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(body); err != nil {
			loglevel.Warnf("[http:error] failed to send the probe configuration: %v", err)
		}
	}
}
