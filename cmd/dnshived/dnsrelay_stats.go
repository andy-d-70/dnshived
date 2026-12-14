// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"os"

	"dnshived/internal/agent"
)

// dnsRelayStatsResponse is GET /api/v1/dnsrelay-stats' own wire shape.
type dnsRelayStatsResponse struct {
	Available bool `json:"available"`

	Entries       int     `json:"entries,omitempty"`
	CacheSize     int     `json:"cache_size,omitempty"`
	CacheMaxBytes int     `json:"cache_max_bytes,omitempty"`
	BytesUsed     int64   `json:"bytes_used,omitempty"`
	Hits          uint64  `json:"hits,omitempty"`
	Misses        uint64  `json:"misses,omitempty"`
	HitRatePct    float64 `json:"hit_rate_pct,omitempty"`
	UpdatedAt     string  `json:"updated_at,omitempty"`

	Queries       uint64 `json:"queries,omitempty"`
	Dropped       uint64 `json:"dropped,omitempty"`
	RateLimited   uint64 `json:"rate_limited,omitempty"`
	ForwardLimit  uint64 `json:"forward_limited,omitempty"`
	IfaceWaiting  uint64 `json:"vlan_waiting_limited,omitempty"`
	LocalAnswered uint64 `json:"local_answered,omitempty"`
	Forwarded     uint64 `json:"forwarded,omitempty"`
	UpstreamFails uint64 `json:"upstream_errors,omitempty"`
	ACLDenied     uint64 `json:"acl_denied,omitempty"`
	// Servers and VLANs are handed on as the relay wrote them.
	Servers json.RawMessage `json:"servers,omitempty"`
	VLANs   json.RawMessage `json:"vlans,omitempty"`
}

// readDNSRelayStats reads path (written by cmd/dnshived-dnsrelay's own
// statsFileLoop, same host, no cross-process signaling needed) and returns
// its content.
func readDNSRelayStats(path string) dnsRelayStatsResponse {
	data, err := os.ReadFile(path)
	if err != nil {
		return dnsRelayStatsResponse{Available: false}
	}
	var snap dnsRelayStatsResponse
	if err := json.Unmarshal(data, &snap); err != nil {
		return dnsRelayStatsResponse{Available: false}
	}
	snap.Available = true
	return snap
}

// dnsRelayStatsHandler passes agent.DNSRelayStatsPath's own content
// straight through via readDNSRelayStats.
func dnsRelayStatsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, readDNSRelayStats(agent.DNSRelayStatsFile()))
	}
}

// dhcpStatsHandler hands on what the DHCP relay on this core counted, per VLAN and for its own server.
func dhcpStatsHandler(relay interface {
	Status() (json.RawMessage, error)
}) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		raw, err := relay.Status()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "no DHCP relay is running on this core"})
			return
		}
		writeJSON(w, http.StatusOK, raw)
	}
}
