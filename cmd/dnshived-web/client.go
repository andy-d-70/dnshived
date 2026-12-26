// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/discovery"
	"dnshived/internal/tlspin"
	"dnshived/internal/transport"
)

// errNodeBelievedOffline is the synthetic error fetchAllNodes returns for
// a node the shared reachability cache already believes is dead
// (reachability.go).
var errNodeBelievedOffline = errors.New("node offline (per cluster peer reachability)")

var rawClusterTransport = transport.Tune(&http.Transport{TLSClientConfig: tlspin.Config()})

// clusterTransport wraps the raw transport above with the
// shared node-reachability belief (reachability.go).
var clusterTransport http.RoundTripper = reachabilityRoundTripper{inner: probePinTransport}

type reachabilityRoundTripper struct {
	inner http.RoundTripper
}

func (rt reachabilityRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	addr := req.URL.Host
	if reachability.isDead(addr) {
		fb := reachability.fallbackFor(addr)
		if fb == "" {
			return nil, errNodeBelievedOffline
		}
		rerouted := req.Clone(req.Context())
		rerouted.URL.Host = fb
		rerouted.Host = fb
		return rt.inner.RoundTrip(rerouted)
	}
	resp, err := rt.inner.RoundTrip(req)
	if err != nil {
		if countsAsDead(err) {
			reachability.markDead(addr)
		}
		return resp, err
	}
	reachability.markAlive(addr)
	return resp, nil
}

// nodeStatus mirrors the subset of /api/v1/status's fields this UI needs.
type nodeStatus struct {
	// ConfigJournal is the configuration journal's state; absent or null when it is off or the daemon is older.
	ConfigJournal json.RawMessage `json:"config_journal"`
	// ConfigStorage is the format the node keeps its configuration in (absent on an older daemon).
	ConfigStorage string `json:"config_storage"`
	NodeID        string `json:"node_id"`
	LogLevel      string `json:"log_level"`
	Hostname      string `json:"hostname"`
	Role          string `json:"role"`
	ClusterID     string `json:"cluster_id"`
	State         string `json:"state"`
	// Decommissioning: the core is leaving the cluster (absent on an older daemon).
	Decommissioning bool `json:"decommissioning,omitempty"`
	// OS is the host's operating system ("debian-13"); Features the optional features it runs. Absent on older daemons.
	OS       string        `json:"os,omitempty"`
	Features *nodeFeatures `json:"features,omitempty"`
	// ReachTargets is the core's view of the reachability targets; absent on older daemons.
	ReachTargets *nodeReach `json:"reach_targets,omitempty"`
	Epoch        uint64     `json:"epoch"`
	Generation   uint64     `json:"generation"`
	Incarnation  uint64     `json:"incarnation"`
	Healthy      bool       `json:"healthy"`
	Serving      []string   `json:"serving"`
	// DHCPActive and DHCPReserved are absent on a daemon without them.
	DHCPActive   *int `json:"dhcp_active,omitempty"`
	DHCPReserved *int `json:"dhcp_reserved,omitempty"`
	// ConfigFormats is absent on a daemon that reads only the single file.
	ConfigFormats []string          `json:"config_formats,omitempty"`
	Watermark     map[string]uint64 `json:"watermark"`
	Version       string            `json:"version"`
	ServerTime    string            `json:"server_time"`
	ScopesHash    string            `json:"scopes_hash"`
	// ConfigHash mirrors Cluster.ConfigDocumentHash().
	ConfigHash string `json:"config_hash"`
	// ConfigHashV2 also covers the sanity-check and backup settings; empty for an older daemon.
	ConfigHashV2 string `json:"config_hash_v2"`
	// OutageRules is nil for a daemon too old to report it.
	OutageRules *nodeOutageRules `json:"outage_rules"`
	// ConfigRevision is nil for a daemon too old to report one.
	ConfigRevision   *int64            `json:"config_revision"`
	PeersVisible     []string          `json:"peers_visible"`
	PeersUnreachable []string          `json:"peers_unreachable"`
	FallbackPeers    map[string]string `json:"fallback_peers"`
	ConfiguredScopes []string          `json:"configured_scopes"`
	// IoTScopes is the subset of ConfiguredScopes with dhcp_iot_defaults set.
	IoTScopes []string `json:"iot_scopes"`
	// DisabledScopes is the subset of ConfiguredScopes with dnsmasq_disabled set.
	DisabledScopes []string `json:"disabled_scopes"`
	PlaneWarnings  []string `json:"plane_warnings"`
	// ForeignDHCP is absent on a daemon that does not report it.
	ForeignDHCP []nodeForeignDHCP `json:"foreign_dhcp,omitempty"`
	// DHCPUnanswered: scopes with requests this core heard go unanswered; absent on an older daemon.
	DHCPUnanswered []string `json:"dhcp_unanswered,omitempty"`
	StateSince     string   `json:"state_since"`
	// MgmtVIPState / HoldsMgmtVIP: this node's own last-sampled VRRP
	// state for the separate management-VIP keepalived instance.
	MgmtVIPState string `json:"mgmt_vip_state,omitempty"`
	HoldsMgmtVIP bool   `json:"holds_mgmt_vip,omitempty"`
	// Paths: this node's own view of every
	// alternate (worker-trunk) path to every other core role.
	Paths    []nodePathStatus   `json:"paths,omitempty"`
	Topology []nodeTopoSighting `json:"topology,omitempty"`
	// TopologyTrunks: trunk interfaces the node beacons on, so a trunk that
	// hears no peer at all can be flagged (see trunkPathWarnings).
	TopologyTrunks []string `json:"topology_trunks,omitempty"`
	// TopologyTrunkFilters: why the host's reverse-path filter drops beacons on a trunk.
	TopologyTrunkFilters map[string]string `json:"trunk_filters,omitempty"`
	// StoreProblems: what is wrong with this node's replicated stores, per store.
	StoreProblems map[string][]string `json:"store_problems,omitempty"`
	// StoreCheck: the self-check of each replicated store; absent on an older daemon.
	StoreCheck map[string]nodeStoreCheck `json:"store_check,omitempty"`
	// ScopePaths: this node's own live
	// per-scope beacon state.
	ScopePaths []nodeScopeBeaconStatus `json:"scope_paths,omitempty"`
	// ParallelProbing is only ever set by a probe host's own GET
	// /api/v1/status (cmd/dnshived-probe).
	ParallelProbing bool `json:"parallel_probing,omitempty"`
}

// nodeForeignDHCP is a DHCP server outside the cluster that a core heard answering on a scope.
type nodeForeignDHCP struct {
	Scope   string `json:"scope"`
	Server  string `json:"server"`
	AgeSecs int64  `json:"age_secs"`
}

// nodeOutageRules mirrors the "outage_rules" object of /api/v1/status.
type nodeOutageRules struct {
	Active          bool   `json:"active"`
	RequiredVersion string `json:"required_version"`
	ConfigState     string `json:"config_state"`
	ConfigStateWhy  string `json:"config_state_why"`
	MembershipHold  string `json:"membership_hold"`
}

// nodePathStatus mirrors internal/cluster.FallbackStatus's own JSON shape.
type nodePathStatus struct {
	Role      string `json:"role"`
	Parent    string `json:"parent"`
	Addr      string `json:"addr"`
	Reachable bool   `json:"reachable"`
	LastError string `json:"last_error,omitempty"`
	// Score (0-100, higher = more trusted) — see internal/cluster.
	Score int `json:"score"`
}

// nodeTopoSighting mirrors internal/topobeacon.Sighting's own JSON shape.
type nodeTopoSighting struct {
	MyIface   string    `json:"my_iface"`
	MyKind    string    `json:"my_kind"`
	PeerRole  string    `json:"peer_role"`
	PeerIface string    `json:"peer_iface"`
	PeerKind  string    `json:"peer_kind"`
	LastSeen  time.Time `json:"last_seen"`
	Count     int64     `json:"count"`
}

// nodeScopeBeaconStatus mirrors internal/topobeacon.ScopeStatus's own JSON
// shape.
type nodeScopeBeaconStatus struct {
	Scope             string    `json:"scope"`
	PeerRole          string    `json:"peer_role"`
	Reachable         bool      `json:"reachable"`
	ConsecutiveMisses int       `json:"consecutive_misses"`
	LastChecked       time.Time `json:"last_checked"`
	Parent            string    `json:"parent,omitempty"`
	VLANID            int       `json:"vlan_id,omitempty"`
}

// probeResult mirrors an external probe host's GET /api/v1/probe/<scope>
// response shape (cmd/dnshived-probe's own API).
type probeResult struct {
	Scope    string `json:"scope"`
	ProbedAt string `json:"probed_at"`
	// DHCPProbedAt and DNSProbedAt are when each part finished; a part that
	// has not run yet is flagged pending. Older probe hosts send neither.
	DHCPProbedAt string `json:"dhcp_probed_at"`
	DNSProbedAt  string `json:"dns_probed_at"`
	DHCPPending  bool   `json:"dhcp_pending"`
	DNSPending   bool   `json:"dns_pending"`
	// Pending is true before a probe host's own sweep ticker has completed its
	// first tick (e.g. right after a restart).
	Pending bool `json:"pending"`
	// Enabled is false when a scope opted out of probing (e.g. the record-
	// level config.DNSRecord.ProbeDisabled).
	Enabled   bool `json:"enabled"`
	Reachable bool `json:"reachable"`
	DHCP      struct {
		Verdict string   `json:"verdict"`
		Servers []string `json:"servers"`
		Error   string   `json:"error"`
		Valid   bool     `json:"valid"`
		Reason  string   `json:"reason,omitempty"`
		// OfferMS is how long the first offer took.
		OfferMS int64 `json:"offer_ms,omitempty"`
		// Offers is the actual offered lease IP per responding server.
		Offers []probeDHCPOffer `json:"offers,omitempty"`
	} `json:"dhcp"`
	DNS struct {
		Answered  bool   `json:"answered"`
		LatencyMS int64  `json:"latency_ms"`
		Error     string `json:"error"`
		Valid     bool   `json:"valid"`
		Reason    string `json:"reason,omitempty"`
	} `json:"dns"`
	// DNSChecks is the full per-record detail (name/type/expected/got) behind
	// the single-check DNS summary above.
	DNSChecks []probeDNSCheck `json:"dns_checks,omitempty"`
	// QueueWaitMS is only ever set by a "probe now" on-demand trigger, never
	// the regular sweep.
	QueueWaitMS int64 `json:"queue_wait_ms,omitempty"`
}

// anyPending is true while the probe host has not finished the whole result
// or one of its parts for this scope.
func (p probeResult) anyPending() bool { return p.Pending || p.DHCPPending || p.DNSPending }

// oldestProbedAt is the oldest stamp among the parts that have run, so a
// result counts as fresh only when every part is; zero when none is known.
func (p probeResult) oldestProbedAt() time.Time {
	stamps := []string{p.DHCPProbedAt, p.DNSProbedAt}
	if p.DHCPPending {
		stamps[0] = ""
	}
	if p.DNSPending {
		stamps[1] = ""
	}
	var oldest time.Time
	for _, raw := range stamps {
		if raw == "" {
			continue
		}
		if at, err := time.Parse(time.RFC3339, raw); err == nil && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
	}
	if oldest.IsZero() {
		oldest, _ = time.Parse(time.RFC3339, p.ProbedAt)
	}
	return oldest
}

// probeDHCPOffer mirrors cmd/dnshived-probe.DHCPOfferDetail.
type probeDHCPOffer struct {
	ServerID  string `json:"server_id"`
	OfferedIP string `json:"offered_ip"`
}

// probeDNSCheck mirrors cmd/dnshived-probe.DNSCheckResult.
type probeDNSCheck struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Against   string `json:"against"`
	Answered  bool   `json:"answered"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"`
	Skipped   string `json:"skipped,omitempty"`
	Expected  string `json:"expected,omitempty"`
	Got       string `json:"got,omitempty"`
	Valid     bool   `json:"valid,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// daemonStatus mirrors GET /api/v1/daemons's per-unit entry shape (see
// internal/daemonstatus and cmd/dnshived/main.go).
type daemonStatus struct {
	Unit        string `json:"unit"`
	LoadState   string `json:"load_state"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	UptimeSec   int64  `json:"uptime_seconds"`
	Version     string `json:"version"`
	Error       string `json:"error"`
	PID         int    `json:"pid"`
	User        string `json:"user"`
	ActiveCount int    `json:"active_count"`
	TotalCount  int    `json:"total_count"`
}

type daemonsResponse struct {
	NodeID  string         `json:"node_id"`
	Daemons []daemonStatus `json:"daemons"`
}

// event mirrors one GET /api/v1/events entry (internal/eventlog.Event).
type event struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"ts"`
	Level     string    `json:"level"`
	Prefix    string    `json:"prefix"`
	Message   string    `json:"message"`
	NodeID    string    `json:"node_id"`
}

// systemInfo mirrors GET /api/v1/system's response shape
// (internal/sysinfo.Info).
type systemInfo struct {
	LoadAvg1   float64 `json:"load_avg_1"`
	LoadAvg5   float64 `json:"load_avg_5"`
	CPUCount   int     `json:"cpu_count"`
	MemTotalMB int64   `json:"memory_total_mb"`
	MemUsedMB  int64   `json:"memory_used_mb"`
	MemPct     int     `json:"memory_used_pct"`
	UptimeSec  int64   `json:"uptime_seconds"`
	OS         string  `json:"os,omitempty"`

	CPUBusyPct     *int     `json:"cpu_busy_pct,omitempty"`
	CPUStealPct    *int     `json:"cpu_steal_pct,omitempty"`
	SwapTotalMB    *int64   `json:"swap_total_mb,omitempty"`
	SwapUsedMB     *int64   `json:"swap_used_mb,omitempty"`
	DiskPath       string   `json:"disk_path,omitempty"`
	DiskTotalMB    int64    `json:"disk_total_mb,omitempty"`
	DiskUsedMB     int64    `json:"disk_used_mb,omitempty"`
	DiskPct        int      `json:"disk_used_pct,omitempty"`
	PressureIO     *float64 `json:"pressure_io_avg60,omitempty"`
	PressureCPU    *float64 `json:"pressure_cpu_avg60,omitempty"`
	PressureMemory *float64 `json:"pressure_memory_avg60,omitempty"`
}

// tokenInfo mirrors one entry of GET /api/v1/token/status (arbiter only).
type tokenInfo struct {
	Owner     string `json:"owner"`
	ExpiresAt string `json:"expires_at"`
	Expired   bool   `json:"expired"`
}

// authorityCheck mirrors GET /api/v1/authority/<scope>'s response shape
// (internal/agent.AuthorityCheck).
type authorityCheck struct {
	Scope         string `json:"scope"`
	Allowed       bool   `json:"allowed"`
	Serving       bool   `json:"serving"`
	Decision      string `json:"decision"`
	Reason        string `json:"reason"`
	PrimaryReason string `json:"primary_reason"`
	EvaluatedAt   string `json:"evaluated_at"`
	Checks        []struct {
		Name   string `json:"name"`
		Pass   bool   `json:"pass"`
		Detail string `json:"detail"`
	} `json:"checks"`
}

// maxClientBody caps what the web UI reads from one node response.
const maxClientBody = 8 << 20

var httpClient = &http.Client{Timeout: 5 * time.Second, Transport: clusterTransport}

// clusterSnapshotHTTPClient is fetchClusterSnapshot's own dedicated
// client, needing a real margin over the plain httpClient's 5s.
var clusterSnapshotHTTPClient = &http.Client{Timeout: 10 * time.Second, Transport: clusterTransport}

// coordinatorPushClient is pushConfigViaCoordinator's own dedicated
// client.
var coordinatorPushClient = &http.Client{Timeout: 30 * time.Second, Transport: clusterTransport}

// bigDocHTTPClient carries the calls whose body is the whole configuration or
// the staged candidate, which grow with the cluster; the plain httpClient's 5
// seconds are too short for a document of many megabytes.
var bigDocHTTPClient = &http.Client{Timeout: 90 * time.Second, Transport: clusterTransport}

// directHTTPClient bypasses the shared reachability belief cache entirely
// (the pin router, not the reachability-wrapped one httpClient uses).
var directHTTPClient = &http.Client{Timeout: 5 * time.Second, Transport: probePinTransport}

func doGet(cl *http.Client, node NodeConfig, path string, v interface{}) (status int, err error) {
	req, err := http.NewRequest(http.MethodGet, node.baseURL()+path, nil)
	if err != nil {
		return 0, err
	}
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxClientBody))
	if err != nil {
		return resp.StatusCode, err
	}
	if err := json.Unmarshal(body, v); err != nil {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > 60 {
			snippet = snippet[:60] + "…"
		}
		return resp.StatusCode, fmt.Errorf("HTTP %s, not a JSON answer (%s: %q)", resp.Status, resp.Header.Get("Content-Type"), snippet)
	}
	return resp.StatusCode, nil
}

func fetchDiscoveredNodes(node NodeConfig) []discovery.Candidate {
	var candidates []discovery.Candidate
	if _, err := doGet(httpClient, node, "/api/v1/discovered-nodes", &candidates); err != nil {
		return nil
	}
	return candidates
}

// clusterSnapshotResponse/clusterSnapshotNode mirror GET
// /api/v1/cluster/snapshot's wire shape (cmd/dnshived's own
// cluster_snapshot.go).
type clusterSnapshotResponse struct {
	Self  clusterSnapshotNode            `json:"self"`
	Peers map[string]clusterSnapshotNode `json:"peers"`
	// Tokens is GET /api/v1/token/status's own response, fetched server-side
	// from self's own loopback address.
	Tokens json.RawMessage `json:"tokens,omitempty"`

	// FetchStart and FetchEnd bound the request that produced this copy; every
	// node's server_time lies inside that window when the clocks agree.
	FetchStart time.Time `json:"-"`
	FetchEnd   time.Time `json:"-"`
}

type clusterSnapshotNode struct {
	Status  json.RawMessage `json:"status,omitempty"`
	System  json.RawMessage `json:"system,omitempty"`
	Events  json.RawMessage `json:"events,omitempty"`
	Daemons json.RawMessage `json:"daemons,omitempty"`
	Error   string          `json:"error,omitempty"`
	// Via is "fallback" when the daemon fetched this node's bundle over its
	// scope-VLAN fallback address because its mgmt path is down.
	Via string `json:"via,omitempty"`
}

// fetchClusterSnapshot calls GET /api/v1/cluster/snapshot on entry.
// While someone uses the UI, refreshSnapshotLoop keeps the cached copy
// younger than snapshotRefreshAfter, so a page never waits for the cores;
// pages accept a copy up to snapshotMaxServeAge old in that case.
const (
	clusterSnapshotCacheTTL = 3 * time.Second
	snapshotRefreshAfter    = 4 * time.Second
	snapshotMaxServeAge     = 6 * time.Second
	uiActiveWindow          = 2 * time.Minute
)

var (
	clusterSnapshotCacheMu   sync.Mutex
	clusterSnapshotCacheAt   time.Time
	clusterSnapshotCacheAddr string
	clusterSnapshotCacheResp clusterSnapshotResponse
	clusterSnapshotCacheOK   bool

	lastUIActivity atomic.Int64
)

// noteUIActivity marks that an operator is using the UI right now.
func noteUIActivity() { lastUIActivity.Store(time.Now().UnixNano()) }

func uiActive() bool {
	return time.Since(time.Unix(0, lastUIActivity.Load())) < uiActiveWindow
}

func fetchClusterSnapshot(entry NodeConfig) (clusterSnapshotResponse, bool) {
	maxAge := clusterSnapshotCacheTTL
	if uiActive() {
		maxAge = snapshotMaxServeAge
	}
	clusterSnapshotCacheMu.Lock()
	if clusterSnapshotCacheAddr == entry.Addr && time.Since(clusterSnapshotCacheAt) < maxAge {
		resp, ok := clusterSnapshotCacheResp, clusterSnapshotCacheOK
		clusterSnapshotCacheMu.Unlock()
		return resp, ok
	}
	clusterSnapshotCacheMu.Unlock()
	return fetchClusterSnapshotFresh(entry)
}

// cachedClusterSnapshot returns the cached snapshot when it is younger than maxAge, without fetching.
func cachedClusterSnapshot(maxAge time.Duration) (clusterSnapshotResponse, bool) {
	clusterSnapshotCacheMu.Lock()
	defer clusterSnapshotCacheMu.Unlock()
	if !clusterSnapshotCacheOK || time.Since(clusterSnapshotCacheAt) >= maxAge {
		return clusterSnapshotResponse{}, false
	}
	return clusterSnapshotCacheResp, true
}

func fetchClusterSnapshotFresh(entry NodeConfig) (clusterSnapshotResponse, bool) {
	var resp clusterSnapshotResponse
	start := time.Now()
	status, err := doGet(clusterSnapshotHTTPClient, entry, "/api/v1/cluster/snapshot", &resp)
	end := time.Now()
	ok := err == nil && status == http.StatusOK
	if ok && len(resp.Self.Status) == 0 && resp.Self.Error == "" {
		ok = false
	}
	if !ok {
		resp = clusterSnapshotResponse{}
	} else {
		resp.FetchStart, resp.FetchEnd = start, end
	}

	clusterSnapshotCacheMu.Lock()
	clusterSnapshotCacheAddr = entry.Addr
	clusterSnapshotCacheAt = end
	clusterSnapshotCacheResp = resp
	clusterSnapshotCacheOK = ok
	clusterSnapshotCacheMu.Unlock()

	return resp, ok
}

// refreshSnapshotLoop refreshes the cluster snapshot in the background
// while the UI is in use, and does nothing while it is idle.
func refreshSnapshotLoop(ref *configRef) {
	for range time.Tick(500 * time.Millisecond) {
		if !uiActive() {
			continue
		}
		self, ok := selfNodeConfig(ref.Load())
		if !ok {
			continue
		}
		clusterSnapshotCacheMu.Lock()
		age := time.Since(clusterSnapshotCacheAt)
		same := clusterSnapshotCacheAddr == self.Addr
		clusterSnapshotCacheMu.Unlock()
		if !same || age >= snapshotRefreshAfter {
			fetchClusterSnapshotFresh(self)
		}
	}
}

func resolveClusterSnapshot(cfg *WebConfig, nodes []NodeConfig) (byAddr map[string]clusterSnapshotNode, snap clusterSnapshotResponse, ok bool) {
	self, ok := selfNodeConfig(cfg)
	if !ok {
		return nil, clusterSnapshotResponse{}, false
	}
	snap, ok = fetchClusterSnapshot(self)
	if !ok {
		return nil, clusterSnapshotResponse{}, false
	}
	byAddr = make(map[string]clusterSnapshotNode, 1+len(snap.Peers))
	byAddr[self.Addr] = snap.Self
	for addr, sn := range snap.Peers {
		byAddr[addr] = sn
	}
	for _, n := range nodes {
		if _, found := byAddr[n.Addr]; !found {
			return nil, clusterSnapshotResponse{}, false
		}
	}
	return byAddr, snap, true
}

// fetchAllDaemons is every core-node daemon-list fetch's shared tiered
// call (checkDaemonHealth, handleDaemons' core-node half,
// ownerDaemonUptime).
func fetchAllDaemons(cfg *WebConfig, nodes []NodeConfig) []nodeResult[daemonsResponse] {
	if results, ok := fetchAllDaemonsViaSnapshot(cfg, nodes); ok {
		return results
	}
	return fetchAllNodes(nodes, fetchDaemons)
}

func fetchAllDaemonsViaSnapshot(cfg *WebConfig, nodes []NodeConfig) ([]nodeResult[daemonsResponse], bool) {
	byAddr, _, ok := resolveClusterSnapshot(cfg, nodes)
	if !ok {
		return nil, false
	}
	fetchedAt := time.Now()
	results := make([]nodeResult[daemonsResponse], len(nodes))
	for i, n := range nodes {
		sn := byAddr[n.Addr]
		res := nodeResult[daemonsResponse]{Node: n, FetchedAt: fetchedAt}
		switch {
		case sn.Error != "":
			res.Err = errors.New(sn.Error)
		case len(sn.Daemons) == 0:
			res.Err = errors.New("daemons not available in cluster snapshot")
		default:
			var dr daemonsResponse
			if err := json.Unmarshal(sn.Daemons, &dr); err != nil {
				res.Err = err
			} else {
				res.Value = dr
			}
		}
		results[i] = res
	}
	return results, true
}

// fetchAllEvents is Logs' shared tiered call for core nodes.
func fetchAllEvents(cfg *WebConfig, nodes []NodeConfig, n int) ([]nodeResult[[]event], bool) {
	byAddr, _, ok := resolveClusterSnapshot(cfg, nodes)
	if !ok || n != logsFetchPerNode {
		return nil, false
	}
	fetchedAt := time.Now()
	results := make([]nodeResult[[]event], len(nodes))
	for i, node := range nodes {
		sn := byAddr[node.Addr]
		res := nodeResult[[]event]{Node: node, FetchedAt: fetchedAt}
		switch {
		case sn.Error != "":
			res.Err = errors.New(sn.Error)
		case len(sn.Events) == 0:
		default:
			var evts []event
			if err := json.Unmarshal(sn.Events, &evts); err != nil {
				res.Err = err
			} else {
				res.Value = evts
			}
		}
		results[i] = res
	}
	return results, true
}

// releaseLease calls POST /api/v1/leases/<scope>/release on node.
func releaseLease(node NodeConfig, scope, mac, ip string) error {
	form := url.Values{"mac": {mac}, "ip": {ip}}
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/leases/"+url.PathEscape(scope)+"/release", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("release lease: node returned status %d", resp.StatusCode)
	}
	return nil
}

type scopeNeighbor struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Complete bool   `json:"complete"`
}

// fetchNeighbors reads the neighbor table of a scope's VLAN on node.
func fetchNeighbors(node NodeConfig, scope string) ([]scopeNeighbor, error) {
	var out struct {
		Neighbors []scopeNeighbor `json:"neighbors"`
	}
	status, err := doGet(httpClient, node, "/api/v1/neighbors/"+url.PathEscape(scope), &out)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	return out.Neighbors, nil
}

// probeNeighbors asks node to resolve the addresses on the scope's VLAN and returns what answered.
func probeNeighbors(node NodeConfig, scope string, ips []string) ([]scopeNeighbor, int, error) {
	body, err := json.Marshal(map[string][]string{"ips": ips})
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/neighbors/"+url.PathEscape(scope)+"/probe", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("node returned status %d", resp.StatusCode)
	}
	var out struct {
		Neighbors []scopeNeighbor `json:"neighbors"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, resp.StatusCode, err
	}
	return out.Neighbors, resp.StatusCode, nil
}

// refreshProbeClient is a dedicated, longer-timeout client for
// triggerProbeNow only.
var refreshProbeClient = &http.Client{Timeout: 30 * time.Second, Transport: clusterTransport}

// triggerProbeNow calls POST /api/v1/probe/<scope>/refresh on node.
func triggerProbeNow(node NodeConfig, scope string) (probeResult, error) {
	var pr probeResult
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/probe/"+url.PathEscape(scope)+"/refresh", nil)
	if err != nil {
		return pr, err
	}
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := refreshProbeClient.Do(req)
	if err != nil {
		return pr, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return pr, fmt.Errorf("a probe for this scope is already running — try again shortly")
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxClientBody))
		return pr, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return pr, err
	}
	return pr, nil
}

// restartUnitPath returns the downstream restart endpoint for node.
func restartUnitPath(unit string, isProbeHost bool) string {
	if isProbeHost {
		return "/api/v1/restart"
	}
	return "/api/v1/daemons/" + url.PathEscape(unit) + "/restart"
}

func restartUnit(node NodeConfig, unit string, isProbeHost bool) (throttled bool, err error) {
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+restartUnitPath(unit, isProbeHost), nil)
	if err != nil {
		return false, err
	}
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := refreshProbeClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxClientBody))
		return false, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	var result struct {
		Throttled bool `json:"throttled"`
	}
	json.NewDecoder(resp.Body).Decode(&result) // best-effort — a 202 self-restart body may never fully arrive
	return result.Throttled, nil
}

// restartWaitTimeout bounds how long waitNodeStable will poll a
// just-restarted node before giving up and reporting it as a real,
// explicit warning.
const restartWaitTimeout = 60 * time.Second

func waitNodeStable(node NodeConfig, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if st, err := fetchStatus(node); err == nil && st.State == "STABLE" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("did not reach STABLE within %s", timeout)
		}
		time.Sleep(2 * time.Second)
	}
}

func pushProbeHostParallelProbing(node NodeConfig, enabled bool) error {
	body, err := json.Marshal(map[string]bool{"parallel_probing": enabled})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/config", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := refreshProbeClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxClientBody))
		return fmt.Errorf("status %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}

// probeClusterNodePatch mirrors cmd/dnshived-probe's own ClusterNode wire
// shape ({name,addr,tls}).
type probeClusterNodePatch struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	TLS  bool   `json:"tls"`
}

func pushProbeHostClusterNodes(probe NodeConfig, nodes []probeClusterNodePatch) error {
	body, err := json.Marshal(map[string]interface{}{"cluster_nodes": nodes})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, probe.baseURL()+"/api/v1/config", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if probe.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+probe.AdminToken)
	}
	resp, err := refreshProbeClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxClientBody))
		return fmt.Errorf("status %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}

func fetchStatus(node NodeConfig) (nodeStatus, error) {
	var s nodeStatus
	status, err := doGet(httpClient, node, "/api/v1/status", &s)
	if err != nil {
		return s, err
	}
	if status != http.StatusOK {
		return s, fmt.Errorf("status %d", status)
	}
	return s, nil
}

// fetchDaemons calls GET /api/v1/daemons — no server-side rate limit
// (local systemctl query only), safe to poll on every page load.
func fetchDaemons(node NodeConfig) (daemonsResponse, error) {
	var d daemonsResponse
	status, err := doGet(httpClient, node, "/api/v1/daemons", &d)
	if err != nil {
		return d, err
	}
	if status != http.StatusOK {
		return d, fmt.Errorf("status %d", status)
	}
	return d, nil
}

// dnsRelayStatsResult mirrors cmd/dnshived's own dnsRelayStatsResponse
// wire shape.
type dnsRelayStatsResult struct {
	Available     bool    `json:"available"`
	Entries       int     `json:"entries,omitempty"`
	CacheSize     int     `json:"cache_size,omitempty"`
	CacheMaxBytes int     `json:"cache_max_bytes,omitempty"`
	BytesUsed     int64   `json:"bytes_used,omitempty"`
	Hits          uint64  `json:"hits,omitempty"`
	Misses        uint64  `json:"misses,omitempty"`
	HitRatePct    float64 `json:"hit_rate_pct,omitempty"`
	UpdatedAt     string  `json:"updated_at,omitempty"`
}

// fetchDNSRelayStats calls GET /api/v1/dnsrelay-stats.
func fetchDNSRelayStats(node NodeConfig) (dnsRelayStatsResult, error) {
	var s dnsRelayStatsResult
	status, err := doGet(httpClient, node, "/api/v1/dnsrelay-stats", &s)
	if err != nil {
		return s, err
	}
	if status != http.StatusOK {
		return s, fmt.Errorf("status %d", status)
	}
	return s, nil
}

// fetchEvents calls GET /api/v1/events?n=<n> — no server-side rate
// limit.
func fetchEvents(node NodeConfig, n int) ([]event, error) {
	var evts []event
	status, err := doGet(httpClient, node, fmt.Sprintf("/api/v1/events?n=%d", n), &evts)
	if err != nil {
		return evts, err
	}
	if status != http.StatusOK {
		return evts, fmt.Errorf("status %d", status)
	}
	return evts, nil
}

// fetchDnsmasqLog calls GET /api/v1/dnsmasq-log/<scope>?n=<n> on a core
// node.
func fetchDnsmasqLog(node NodeConfig, scope string, n int) ([]string, error) {
	lines, _, err := fetchDnsmasqLogFull(node, scope, n)
	return lines, err
}

// fetchDnsmasqLogFull is fetchDnsmasqLog's full-response counterpart.
func fetchDnsmasqLogFull(node NodeConfig, scope string, n int) (lines []string, note string, err error) {
	var out struct {
		Lines []string `json:"lines"`
		Note  string   `json:"note,omitempty"`
	}
	status, err := doGet(httpClient, node, fmt.Sprintf("/api/v1/dnsmasq-log/%s?n=%d", url.PathEscape(scope), n), &out)
	if err != nil {
		return nil, "", err
	}
	if status != http.StatusOK {
		return nil, "", fmt.Errorf("status %d", status)
	}
	return out.Lines, out.Note, nil
}

// fetchDaemonLog calls GET /api/v1/daemon-log/<unit>?n=<n>.
func fetchDaemonLog(node NodeConfig, unit string, n int) ([]string, error) {
	var out struct {
		Lines []string `json:"lines"`
	}
	status, err := doGet(httpClient, node, fmt.Sprintf("/api/v1/daemon-log/%s?n=%d", url.PathEscape(unit), n), &out)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	return out.Lines, nil
}

// dnsmasqLease mirrors GET /api/v1/leases/{scope}'s per-entry shape
// (internal/dhcplease.Lease on the daemon side).
type dnsmasqLease struct {
	Expiry       time.Time `json:"expiry"`
	NeverExpires bool      `json:"never_expires"`
	MAC          string    `json:"mac"`
	IP           string    `json:"ip"`
	Hostname     string    `json:"hostname,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
}

// fetchDnsmasqLeases calls GET /api/v1/leases/<scope> on a core node.
func fetchDnsmasqLeases(node NodeConfig, scope string) ([]dnsmasqLease, error) {
	var out struct {
		Leases []dnsmasqLease `json:"leases"`
	}
	status, err := doGet(httpClient, node, "/api/v1/leases/"+url.PathEscape(scope), &out)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	return out.Leases, nil
}

type hostsViewScope struct {
	Leases      []dnsmasqLease  `json:"leases"`
	Neighbors   []scopeNeighbor `json:"neighbors"`
	NeighborsOK bool            `json:"neighbors_ok"`
}

// fetchHostsView reads the leases and neighbour tables of many scopes of one
// core in one call. It returns nil when the core cannot answer that (an older
// version, an error); the caller then asks per scope.
func fetchHostsView(node NodeConfig, scopes []string) map[string]hostsViewScope {
	var out struct {
		Scopes map[string]hostsViewScope `json:"scopes"`
	}
	status, err := doGet(bigDocHTTPClient, node, "/api/v1/hosts-view?scopes="+url.QueryEscape(strings.Join(scopes, ",")), &out)
	if err != nil || status != http.StatusOK || out.Scopes == nil {
		return nil
	}
	return out.Scopes
}

// fetchProbe calls GET /api/v1/probe/<scope> on an external probe host.
func fetchProbe(node NodeConfig, scope string) (probeResult, error) {
	var pr probeResult
	_, err := doGet(httpClient, node, "/api/v1/probe/"+url.PathEscape(scope), &pr)
	if err != nil {
		return pr, err
	}
	return pr, nil
}

// fetchProbeBatch reads every stored result of one probe host in one call. It
// returns nil when the host cannot answer that (an older version, an error), and
// the caller then asks per scope.
func fetchProbeBatch(node NodeConfig) map[string]probeResult {
	var out struct {
		Results map[string]probeResult `json:"results"`
	}
	status, err := doGet(httpClient, node, "/api/v1/probe-results", &out)
	if err != nil || status != http.StatusOK || out.Results == nil {
		return nil
	}
	return out.Results
}

// fetchSystem calls GET /api/v1/system — no server-side rate limit.
func fetchSystem(node NodeConfig) (systemInfo, error) {
	var si systemInfo
	status, err := doGet(httpClient, node, "/api/v1/system", &si)
	if err != nil {
		return si, err
	}
	if status != http.StatusOK {
		return si, fmt.Errorf("status %d", status)
	}
	return si, nil
}

// fetchTokenStatus calls GET /api/v1/token/status.
func fetchTokenStatus(node NodeConfig) (map[string]tokenInfo, error) {
	tokens := make(map[string]tokenInfo)
	status, err := doGet(httpClient, node, "/api/v1/token/status", &tokens)
	if err != nil {
		return tokens, err
	}
	if status != http.StatusOK {
		return tokens, fmt.Errorf("status %d", status)
	}
	return tokens, nil
}

// fetchAuthority calls GET /api/v1/authority/<scope> — no server-side
// rate limit (pure computation over cached state).
func fetchAuthority(node NodeConfig, scope string) (authorityCheck, error) {
	var ac authorityCheck
	status, err := doGet(httpClient, node, "/api/v1/authority/"+url.PathEscape(scope), &ac)
	if err != nil {
		return ac, err
	}
	if status != http.StatusOK {
		return ac, fmt.Errorf("status %d", status)
	}
	return ac, nil
}

// nodeResult pairs one node with a concurrently-fetched value (or the
// error from fetching it).
type nodeResult[T any] struct {
	Node  NodeConfig
	Value T
	Err   error
	// FetchedAt is the local wall-clock moment THIS node's own fetch returned
	// — captured per-goroutine, not once after the whole batch joins.
	FetchedAt time.Time
}

// fetchAllNodes polls every node concurrently, one goroutine per node
// writing its own preallocated index (no mutex needed).
func fetchAllNodes[T any](nodes []NodeConfig, fetch func(NodeConfig) (T, error)) []nodeResult[T] {
	results := make([]nodeResult[T], len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(i int, n NodeConfig) {
			defer wg.Done()
			if reachability.isDead(n.Addr) && !reachability.viaFallback(n.Addr) {
				var zero T
				results[i] = nodeResult[T]{
					Node:      n,
					Value:     zero,
					Err:       errNodeBelievedOffline,
					FetchedAt: time.Now(),
				}
				return
			}
			v, err := fetch(n)
			results[i] = nodeResult[T]{Node: n, Value: v, Err: err, FetchedAt: time.Now()}
		}(i, n)
	}
	wg.Wait()
	return results
}

func pushConfig(node NodeConfig, payload []byte) (status int, respBody []byte, err error) {
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/config", bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := bigDocHTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err = io.ReadAll(io.LimitReader(resp.Body, maxClientBody))
	return resp.StatusCode, respBody, err
}

// pushAudit records one audit entry on one node via POST /api/v1/audit. replicated reports that the node keeps it
// in the cores' shared audit log (older nodes keep only their own file).
func pushAudit(node NodeConfig, actor, action, summary string) (replicated bool, err error) {
	payload, err := json.Marshal(map[string]string{
		"actor": actor, "action": action, "summary": summary,
	})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/audit", bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("status %d", resp.StatusCode)
	}
	var ans struct {
		Replicated bool `json:"replicated"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ans)
	return ans.Replicated, nil
}

// manualProbeDef mirrors cmd/dnshived-probe.ManualProbe.
type manualProbeDef struct {
	Name            string   `json:"name"`
	Interface       string   `json:"interface"`
	VLANID          int      `json:"vlan_id,omitempty"`
	ExpectedServers []string `json:"expected_servers,omitempty"`
}

// watchResult mirrors cmd/dnshived-probe.WatchResult.
type watchResult struct {
	Name            string           `json:"name"`
	Interface       string           `json:"interface"`
	VLANID          int              `json:"vlan_id"`
	ExpectedServers []string         `json:"expected_servers"`
	Pending         bool             `json:"pending"`
	Verdict         string           `json:"verdict"`
	Servers         []string         `json:"servers"`
	Unexpected      []string         `json:"unexpected"`
	Offers          []probeDHCPOffer `json:"offers"`
	OfferMS         int64            `json:"offer_ms"`
	Error           string           `json:"error"`
	ProbedAt        string           `json:"probed_at"`
}

func (w watchResult) def() manualProbeDef {
	return manualProbeDef{Name: w.Name, Interface: w.Interface, VLANID: w.VLANID, ExpectedServers: w.ExpectedServers}
}

// fetchWatch calls the probe host's GET /api/v1/watch.
func fetchWatch(node NodeConfig) ([]watchResult, error) {
	var out struct {
		ManualProbes []watchResult `json:"manual_probes"`
	}
	status, err := doGet(httpClient, node, "/api/v1/watch", &out)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	return out.ManualProbes, nil
}

// pushProbeHostManualProbes replaces a probe host's whole manual probe list.
func pushProbeHostManualProbes(node NodeConfig, list []manualProbeDef) error {
	if list == nil {
		list = []manualProbeDef{}
	}
	body, err := json.Marshal(map[string]interface{}{"manual_probes": list})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, node.baseURL()+"/api/v1/config", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if node.AdminToken != "" {
		req.Header.Set("Authorization", "Bearer "+node.AdminToken)
	}
	resp, err := refreshProbeClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxClientBody))
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// nodeReach mirrors the daemon's status "reach_targets".
type nodeReach struct {
	OK      bool              `json:"ok"`
	Why     string            `json:"why"`
	Targets []nodeReachTarget `json:"targets"`
}

type nodeReachTarget struct {
	Addr      string `json:"addr"`
	Up        bool   `json:"up"`
	Default   bool   `json:"default,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// nodeFeatures mirrors the daemon's status "features".
type nodeFeatures struct {
	Journal       bool `json:"config_journal"`
	DNSStore      bool `json:"dns_store"`
	DNSFeed       bool `json:"dns_feed"`
	LeaseStore    bool `json:"lease_store"`
	OwnDHCPScopes int  `json:"own_dhcp_scopes"`
	OutageRules   bool `json:"outage_rules"`
}

// names lists the features that are on, in a fixed order.
func (f *nodeFeatures) names() []string {
	if f == nil {
		return nil
	}
	var out []string
	for _, x := range []struct {
		on   bool
		name string
	}{{f.Journal, "journal"}, {f.DNSStore, "dns-store"}, {f.DNSFeed, "dns-feed"}, {f.LeaseStore, "lease-store"}, {f.OwnDHCPScopes > 0, "own-dhcp"}, {f.OutageRules, "outage-rules"}} {
		if x.on {
			out = append(out, x.name)
		}
	}
	return out
}
