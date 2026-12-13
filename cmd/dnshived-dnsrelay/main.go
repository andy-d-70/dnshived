// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"golang.org/x/sys/unix"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dnsrelay/access"
	"dnsrelay/dnsanswer"
	"dnsrelay/netsnap"
)

// ------------------------- Configuration -------------------------

type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(dur)
	return nil
}

func (d Duration) D() time.Duration { return time.Duration(d) }

type Config struct {
	ListenAddr        string   `json:"listen_addr"`
	Upstreams         []string `json:"upstreams"`
	AllowedInterfaces []string `json:"allowed_interfaces"`
	RateLimit         int      `json:"rate_limit"`
	RateBurst         int      `json:"rate_burst"`
	RateLimitScope    string   `json:"rate_limit_scope"` // "subnet" or "host"
	// InterfaceRateLimit/InterfaceRateBurst are a second, AGGREGATE ceiling
	// per interface, checked before RateLimit/RateBurst's own per-source
	// buckets.
	InterfaceRateLimit int `json:"interface_rate_limit"`
	InterfaceRateBurst int `json:"interface_rate_burst"`
	// ForwardRateLimit limits, per client address, the queries sent on to the resolver. Negative turns it off.
	ForwardRateLimit int `json:"forward_rate_limit"`
	ForwardRateBurst int `json:"forward_rate_burst"`
	// FailureCacheSeconds is how long a lookup that failed is first answered from memory (RFC 9520), at least 1.
	FailureCacheSeconds    int `json:"failure_cache_seconds"`
	UpstreamSocketPoolSize int `json:"upstream_socket_pool_size"` // default 16
	CacheSize              int `json:"cache_size"`
	// CacheMaxBytes is an OPTIONAL second ceiling on top of CacheSize's own
	// entry count.
	CacheMaxBytes     int      `json:"cache_max_bytes,omitempty"`
	MaxOutstanding    int      `json:"max_outstanding"`
	MaxTCPConnections int      `json:"max_tcp_connections"`
	MaxTCPPerSource   int      `json:"max_tcp_per_source"`
	Timeout           Duration `json:"timeout"`
	TCPTimeout        Duration `json:"tcp_timeout"`
	MaxPacketSize     int      `json:"max_packet_size"`
	LogFile           string   `json:"log_file"`
	// AddrRefreshInterval controls how often each allowed interface's current
	// IPv4 address set is re-scanned.
	AddrRefreshInterval Duration `json:"addr_refresh_interval"`
	// InterfaceACLs holds an optional per-interface policy override, keyed by
	// interface name (must match an entry in AllowedInterfaces to have any
	// effect).
	InterfaceACLs map[string]ACLConfig `json:"interface_acls,omitempty"`
	// Rewrites holds the cluster-wide query/answer rewrite rules, applied to
	// every configured interface.
	Rewrites []RewriteRule `json:"rewrites,omitempty"`
	// Access is the cluster's access list; AccessAlways are the addresses served
	// no matter what. Both are absent until every core can enforce the list.
	Access       *access.Config `json:"access,omitempty"`
	AccessAlways []string       `json:"access_always,omitempty"`
	// LocalReverse are the served subnets: a reverse name in one that the table does not hold does not exist.
	LocalReverse []string `json:"local_reverse,omitempty"`
	// QueryLog writes one line per query.
	QueryLog bool `json:"query_log,omitempty"`
	// TableFile is the answer table the daemon publishes; names in it are answered here instead of being forwarded.
	// Empty means the relay only forwards. A reload picks up a change.
	TableFile string `json:"table_file,omitempty"`
	// FeedSocket is the unix socket the daemon publishes the table and its changes on. While a table arrives through
	// it, TableFile is not read; the file is only the copy to start from.
	FeedSocket string `json:"feed_socket,omitempty"`

	ifaceRateDefault bool // no interface_rate_limit configured: it follows the subnet's size
}

// ACLConfig is one interface's policy override.
type ACLConfig struct {
	RateLimit *int `json:"rate_limit,omitempty"`
	RateBurst *int `json:"rate_burst,omitempty"`
	// InterfaceRateLimit/InterfaceRateBurst override the cluster-wide
	// aggregate ceiling (Config.InterfaceRateLimit/InterfaceRateBurst) for
	// this one interface.
	InterfaceRateLimit *int     `json:"interface_rate_limit,omitempty"`
	InterfaceRateBurst *int     `json:"interface_rate_burst,omitempty"`
	RateLimitScope     *string  `json:"rate_limit_scope,omitempty"`
	MaxTCPConnections  *int     `json:"max_tcp_connections,omitempty"`
	MaxTCPPerSource    *int     `json:"max_tcp_per_source,omitempty"`
	AllowedQTypes      []string `json:"allowed_qtypes,omitempty"`
	DeniedQTypes       []string `json:"denied_qtypes,omitempty"`
	AllowedDomains     []string `json:"allowed_domains,omitempty"`
	DeniedDomains      []string `json:"denied_domains,omitempty"`
	// Rewrites are this interface's OWN extra rewrite rules, checked BEFORE
	// the cluster-wide Config.Rewrites list (first match wins).
	Rewrites []RewriteRule `json:"rewrites,omitempty"`
}

type RewriteRule struct {
	Match string `json:"match"`
	// Answer synthesizes a static A record locally for Match, for EVERY qtype.
	Answer string `json:"answer,omitempty"`
	// TTL is the synthesized Answer record's TTL, seconds.
	TTL     uint32 `json:"ttl,omitempty"`
	Rewrite string `json:"rewrite,omitempty"`
}

// resolvedRewriteRule is one RewriteRule after load/reload-time validation
// and normalization.
type resolvedRewriteRule struct {
	exact    string // normalized (lowercase, no trailing dot) — used when !wildcard
	wildcard bool
	suffix   string

	answer net.IP // non-nil => Answer action; nil => Rewrite action
	ttl    uint32

	rewriteTo string
}

// matches reports whether qnameLower (already lowercased) is covered by
// this rule's Match.
func (r *resolvedRewriteRule) matches(qnameLower string) bool {
	if r.wildcard {
		return qnameLower == r.suffix || strings.HasSuffix(qnameLower, "."+r.suffix)
	}
	return qnameLower == r.exact
}

// target computes the actual upstream-facing name for a Rewrite action,
// given the specific qnameLower that matched this rule.
func (r *resolvedRewriteRule) target(qnameLower string) string {
	if !r.wildcard || qnameLower == r.suffix {
		return r.rewriteTo
	}
	prefix := qnameLower[:len(qnameLower)-len(r.suffix)-1] // strip the leading "."+suffix
	return prefix + "." + r.rewriteTo
}

// resolveRewriteRules validates and normalizes rules into their
// ready-to-enforce form.
func resolveRewriteRules(rules []RewriteRule) ([]resolvedRewriteRule, error) {
	out := make([]resolvedRewriteRule, 0, len(rules))
	for _, rule := range rules {
		if (rule.Answer == "") == (rule.Rewrite == "") {
			return nil, fmt.Errorf("rewrite rule %q: exactly one of answer/rewrite must be set", rule.Match)
		}
		matchLower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule.Match), "."))
		if matchLower == "" {
			return nil, fmt.Errorf("rewrite rule: empty match")
		}
		var resolved resolvedRewriteRule
		if strings.HasPrefix(matchLower, "*.") {
			resolved.wildcard = true
			resolved.suffix = matchLower[2:]
			if resolved.suffix == "" {
				return nil, fmt.Errorf("rewrite rule %q: wildcard match needs a base domain", rule.Match)
			}
		} else {
			resolved.exact = matchLower
		}
		if rule.Answer != "" {
			ip := net.ParseIP(rule.Answer).To4()
			if ip == nil {
				return nil, fmt.Errorf("rewrite rule %q: invalid answer IPv4 address %q", rule.Match, rule.Answer)
			}
			resolved.answer = ip
			resolved.ttl = rule.TTL
			if resolved.ttl == 0 {
				resolved.ttl = 60
			}
		} else {
			target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule.Rewrite), "."))
			if target == "" {
				return nil, fmt.Errorf("rewrite rule %q: empty rewrite target", rule.Match)
			}
			resolved.rewriteTo = target
		}
		out = append(out, resolved)
	}
	return out, nil
}

// ------------------------- Globals -------------------------

// logMu/lastLogTimes back logThrottled below.
var (
	logMu        sync.Mutex
	lastLogTimes = make(map[string]time.Time)
)

func logThrottled(category string, format string, v ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	if time.Since(lastLogTimes[category]) > 5*time.Second {
		logger.Printf(format, v...)
		lastLogTimes[category] = time.Now()
	}
}

var (
	// cfgPtr is the running configuration, replaced as a whole on every (re)load and never modified in place.
	cfgPtr atomic.Pointer[Config]

	// upstream pools (one per upstream address, each containing multiple sockets), replaced as a whole when the
	// upstream list or the pool size changes
	upstreamPools atomic.Pointer[[]*upstreamPool]

	allowedIfaces atomic.Pointer[map[int]*ifaceInfo]

	// reconcileMu guards BOTH allowedIfaces (via reconfigureInterfaces) AND
	// openSockets (via reconcileAddrSockets) as one combined critical section.
	reconcileMu sync.Mutex

	// openSockets holds the one UDP+TCP socket PAIR actually bound to each
	// currently-live IPv4 address (keyed by ipToUint32) across every allowed
	// interface.
	openSockets map[uint32]*addrSocket

	// udpReaderWG tracks every currently-running udpReadLoopForSocket
	// goroutine.
	udpReaderWG sync.WaitGroup

	// jobs is the one shared UDP work queue every open address's own
	// udpReadLoopForSocket goroutine feeds, drained by the fixed-size
	// udpWorker pool started in main().
	jobs chan udpJob

	// rate limiter: fixed shards, keyed by first byte
	rateShards [256]*rateShard

	outstandingQueries atomic.Int64

	logger *log.Logger

	// Metrics
	queriesTotal   atomic.Uint64
	forwardedTotal atomic.Uint64
	droppedTotal   atomic.Uint64
	aclDeniedTotal atomic.Uint64
	// rewriteAnsweredTotal counts queries answered locally by a RewriteRule's
	// Answer action (never forwarded).
	rewriteAnsweredTotal  atomic.Uint64
	rewriteForwardedTotal atomic.Uint64
	cacheHits             atomic.Uint64
	cacheMisses           atomic.Uint64
	// cacheBytesUsed is the live sum of len(entry.resp) across every shard's
	// own cache.
	cacheBytesUsed   atomic.Int64
	repliesSent      atomic.Uint64
	rateLimitedTotal atomic.Uint64
	upstreamErrors   atomic.Uint64
	tcpConnections   atomic.Int64

	// tcpConnPerIface tracks live TCP connection counts PER INTERFACE, keyed
	// by ifIndex.
	tcpConnPerIface sync.Map // map[int]*atomic.Int64

	// TCP per-source connection tracking
	tcpConnMu     sync.Mutex
	tcpConnPerSrc map[string]int

	// Context for graceful shutdown
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
)

type ifaceInfo struct {
	name string
	// subnet is derived from whichever IPv4 address buildIfaceInfo happened to
	// see first on this interface, and treated as static thereafter.
	subnet *net.IPNet
	// acl is this interface's fully-resolved policy.
	acl *resolvedACL
}

// addrSocket is one UDP+TCP socket PAIR bound to exactly one currently
// live IPv4 address.
type addrSocket struct {
	ip      net.IP
	ifIndex int
	udpConn *net.UDPConn
	tcpLn   *net.TCPListener
	// ifInfo is swapped (never mutated in place) by reconcileAddrSocketsLocked
	// whenever this address's own interface gets a fresh ACL/subnet from a
	// SIGHUP reload.
	ifInfo atomic.Pointer[ifaceInfo]
}

// resolvedACL is one interface's fully-merged, ready-to-enforce policy —
// cluster-wide defaults with any per-interface override already applied.
type resolvedACL struct {
	rateLimit          int
	rateBurst          int
	rateLimitScope     string
	interfaceRateLimit int
	interfaceRateBurst int
	maxTCPConnections  int
	maxTCPPerSource    int
	allowedQTypes      map[uint16]bool
	deniedQTypes       map[uint16]bool
	allowedDomains     []string
	deniedDomains      []string
	rewrites           []resolvedRewriteRule

	// forwardCap bounds the VLAN's queries waiting at the resolver; forwards counts them.
	forwardCap int64
	forwards   *atomic.Int64
	counters   *vlanCounters
}

// qtypeNames maps the ACLConfig-facing type names an operator writes in
// JSON to their real DNS TYPE values.
var qtypeNames = map[string]uint16{
	"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
	"MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "ANY": 255,
}

func parseQTypeNames(names []string) (map[uint16]bool, error) {
	set := make(map[uint16]bool, len(names))
	for _, n := range names {
		qtype, ok := qtypeNames[strings.ToUpper(strings.TrimSpace(n))]
		if !ok {
			return nil, fmt.Errorf("unknown query type %q", n)
		}
		set[qtype] = true
	}
	return set, nil
}

// normalizeDomains lowercases and strips any trailing dot from every
// entry, so domainListMatches never has to re-normalize per query.
func normalizeDomains(domains []string) []string {
	out := make([]string, len(domains))
	for i, d := range domains {
		out[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	}
	return out
}

// domainListMatches reports whether qnameLower (already lowercased)
// equals, or is a subdomain of, any entry in domains (already normalized
// by normalizeDomains).
func domainListMatches(domains []string, qnameLower string) bool {
	for _, d := range domains {
		if qnameLower == d || strings.HasSuffix(qnameLower, "."+d) {
			return true
		}
	}
	return false
}

// resolveACL merges the cluster-wide defaults (the top-level Config
// fields) with name's own InterfaceACLs override, if any, into a
// ready-to-enforce resolvedACL.
func resolveACL(name string) (*resolvedACL, error) {
	acl := &resolvedACL{
		rateLimit:          conf().RateLimit,
		rateBurst:          conf().RateBurst,
		rateLimitScope:     conf().RateLimitScope,
		interfaceRateLimit: conf().InterfaceRateLimit,
		interfaceRateBurst: conf().InterfaceRateBurst,
		maxTCPConnections:  conf().MaxTCPConnections,
		maxTCPPerSource:    conf().MaxTCPPerSource,
	}
	globalRewrites, err := resolveRewriteRules(conf().Rewrites)
	if err != nil {
		return nil, fmt.Errorf("cluster-wide rewrites: %w", err)
	}
	acl.rewrites = globalRewrites
	override, ok := conf().InterfaceACLs[name]
	if !ok {
		return acl, nil
	}
	if override.RateLimit != nil {
		acl.rateLimit = *override.RateLimit
	}
	if override.RateBurst != nil {
		acl.rateBurst = *override.RateBurst
	}
	if override.InterfaceRateLimit != nil {
		acl.interfaceRateLimit = *override.InterfaceRateLimit
	}
	if override.InterfaceRateBurst != nil {
		acl.interfaceRateBurst = *override.InterfaceRateBurst
	}
	if override.RateLimitScope != nil {
		if *override.RateLimitScope != "subnet" && *override.RateLimitScope != "host" {
			return nil, fmt.Errorf("invalid rate_limit_scope override %q", *override.RateLimitScope)
		}
		acl.rateLimitScope = *override.RateLimitScope
	}
	if override.MaxTCPConnections != nil {
		acl.maxTCPConnections = *override.MaxTCPConnections
	}
	if override.MaxTCPPerSource != nil {
		acl.maxTCPPerSource = *override.MaxTCPPerSource
	}
	if len(override.AllowedQTypes) > 0 {
		set, err := parseQTypeNames(override.AllowedQTypes)
		if err != nil {
			return nil, fmt.Errorf("allowed_qtypes: %w", err)
		}
		acl.allowedQTypes = set
	}
	if len(override.DeniedQTypes) > 0 {
		set, err := parseQTypeNames(override.DeniedQTypes)
		if err != nil {
			return nil, fmt.Errorf("denied_qtypes: %w", err)
		}
		acl.deniedQTypes = set
	}
	if len(override.AllowedDomains) > 0 {
		acl.allowedDomains = normalizeDomains(override.AllowedDomains)
	}
	if len(override.DeniedDomains) > 0 {
		acl.deniedDomains = normalizeDomains(override.DeniedDomains)
	}
	if len(override.Rewrites) > 0 {
		ifaceRewrites, err := resolveRewriteRules(override.Rewrites)
		if err != nil {
			return nil, fmt.Errorf("interface %q rewrites: %w", name, err)
		}
		acl.rewrites = append(ifaceRewrites, acl.rewrites...)
	}
	return acl, nil
}

// aclDenies reports whether acl's query-type/domain policy blocks this
// specific query.
func aclDenies(acl *resolvedACL, qname string, qtype uint16) bool {
	if acl == nil {
		return false
	}
	if acl.deniedQTypes != nil && acl.deniedQTypes[qtype] {
		return true
	}
	if acl.allowedQTypes != nil && !acl.allowedQTypes[qtype] {
		return true
	}
	qnameLower := strings.ToLower(qname)
	if acl.deniedDomains != nil && domainListMatches(acl.deniedDomains, qnameLower) {
		return true
	}
	if acl.allowedDomains != nil && !domainListMatches(acl.allowedDomains, qnameLower) {
		return true
	}
	return false
}

// ------------------------- Rate Limiter -------------------------

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (tb *tokenBucket) allow(rate, burst int) bool {
	now := time.Now()
	elapsed := now.Sub(tb.last).Seconds()
	tb.last = now
	tb.tokens += elapsed * float64(rate)
	if tb.tokens > float64(burst) {
		tb.tokens = float64(burst)
	}
	if tb.tokens >= 1.0 {
		tb.tokens--
		return true
	}
	return false
}

type rateShard struct {
	mu      sync.Mutex
	buckets map[[4]byte]*tokenBucket
	order   [][4]byte // FIFO queue of keys for eviction
}

func newRateShard() *rateShard {
	return &rateShard{
		buckets: make(map[[4]byte]*tokenBucket),
	}
}

func keyForScope(ip net.IP, scope string) [4]byte {
	v4 := ip.To4()
	var key [4]byte
	copy(key[:], v4)
	if scope == "subnet" {
		key[3] = 0
	}
	return key
}

func (rs *rateShard) allow(ip net.IP, rate, burst int, scope string) bool {
	key := keyForScope(ip, scope)
	rs.mu.Lock()
	defer rs.mu.Unlock()

	bucket, ok := rs.buckets[key]
	if !ok {
		bucket = &tokenBucket{tokens: float64(burst), last: time.Now()}
		rs.buckets[key] = bucket
		rs.order = append(rs.order, key)
		const maxBucketsPerShard = 1024
		if len(rs.order) > maxBucketsPerShard {
			oldestKey := rs.order[0]
			rs.order = rs.order[1:]
			delete(rs.buckets, oldestKey)
		}
	}
	return bucket.allow(rate, burst)
}

// isAllowed applies THIS query's own interface's rate limit.
func isAllowed(ip net.IP, rateLimit, rateBurst int, rateLimitScope string) bool {
	if ip.To4() == nil {
		return false
	}
	v4 := ip.To4()
	shardIdx := v4[0] ^ v4[1] ^ v4[2] ^ v4[3]
	return rateShards[shardIdx].allow(ip, rateLimit, rateBurst, rateLimitScope)
}

type ifaceLimiter struct {
	mu     sync.Mutex
	bucket *tokenBucket
}

var ifaceLimiters sync.Map // map[int]*ifaceLimiter

func ifaceAllowed(ifIndex, rate, burst int) bool {
	if rate <= 0 {
		return true
	}
	v, _ := ifaceLimiters.LoadOrStore(ifIndex, &ifaceLimiter{bucket: &tokenBucket{tokens: float64(burst), last: time.Now()}})
	l := v.(*ifaceLimiter)
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bucket.allow(rate, burst)
}

func tcpConnCounterFor(ifIndex int) *atomic.Int64 {
	if v, ok := tcpConnPerIface.Load(ifIndex); ok {
		return v.(*atomic.Int64)
	}
	v, _ := tcpConnPerIface.LoadOrStore(ifIndex, new(atomic.Int64))
	return v.(*atomic.Int64)
}

// ------------------------- Cache (sharded) -------------------------

const cacheShardCount = 64
const maxCacheEntrySize = 2048 // don't cache responses larger than this

type cacheKey struct {
	qnameRaw string // lowercased raw wire-format QNAME as string
	qtype    uint16
	qclass   uint16
	do, cd   bool
}

type cacheEntry struct {
	key      cacheKey
	resp     []byte
	storedAt time.Time
	expires  time.Time
	listElem *list.Element
}

type cacheShard struct {
	mu    sync.Mutex
	items map[cacheKey]*cacheEntry
	order *list.List
}

var cacheShards [cacheShardCount]*cacheShard

func initCacheShards() {
	for i := range cacheShards {
		cacheShards[i] = &cacheShard{
			items: make(map[cacheKey]*cacheEntry),
			order: list.New(),
		}
	}
}

func cacheShardIndex(key cacheKey) int {
	h := fnv.New32a()
	h.Write([]byte(key.qnameRaw))
	h.Write([]byte{byte(key.qtype >> 8), byte(key.qtype), byte(key.qclass >> 8), byte(key.qclass)})
	return int(h.Sum32() % cacheShardCount)
}

func cacheGet(key cacheKey) ([]byte, bool) {
	shard := cacheShards[cacheShardIndex(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	entry, ok := shard.items[key]
	if !ok || time.Now().After(entry.expires) {
		if ok {
			removeCacheEntryFromShard(shard, key, entry)
		}
		return nil, false
	}

	elapsed := uint32(time.Since(entry.storedAt).Seconds())
	respCopy := make([]byte, len(entry.resp))
	copy(respCopy, entry.resp)
	decrementTTLs(respCopy, elapsed)
	return respCopy, true
}

func cacheSet(key cacheKey, resp []byte, ttl uint32) {
	if ttl == 0 {
		return
	}
	if len(resp) > maxCacheEntrySize {
		return // skip large responses
	}
	shard := cacheShards[cacheShardIndex(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	if entry, exists := shard.items[key]; exists {
		removeCacheEntryFromShard(shard, key, entry)
	}

	if shard.order.Len() >= conf().CacheSize/cacheShardCount {
		oldest := shard.order.Front()
		if oldest != nil {
			oldEntry := oldest.Value.(*cacheEntry)
			removeCacheEntryFromShard(shard, oldEntry.key, oldEntry)
		}
	}

	if conf().CacheMaxBytes > 0 {
		if len(resp) > conf().CacheMaxBytes {
			return
		}
		for cacheBytesUsed.Load()+int64(len(resp)) > int64(conf().CacheMaxBytes) {
			oldest := shard.order.Front()
			if oldest == nil {
				break
			}
			oldEntry := oldest.Value.(*cacheEntry)
			removeCacheEntryFromShard(shard, oldEntry.key, oldEntry)
		}
	}

	copyResp := make([]byte, len(resp))
	copy(copyResp, resp)

	now := time.Now()
	entry := &cacheEntry{
		key:      key,
		resp:     copyResp,
		storedAt: now,
		expires:  now.Add(time.Duration(ttl) * time.Second),
	}
	entry.listElem = shard.order.PushBack(entry)
	shard.items[key] = entry
	cacheBytesUsed.Add(int64(len(copyResp)))
}

func removeCacheEntryFromShard(shard *cacheShard, key cacheKey, entry *cacheEntry) {
	delete(shard.items, key)
	shard.order.Remove(entry.listElem)
	cacheBytesUsed.Add(-int64(len(entry.resp)))
}

// cacheStats returns a point-in-time entry count across every shard, plus
// the running hit/miss counters — SIGUSR1's own data source (see main's
// signal loop).
func cacheStats() (entries int, hits, misses uint64, bytesUsed int64) {
	for _, shard := range cacheShards {
		shard.mu.Lock()
		entries += len(shard.items)
		shard.mu.Unlock()
	}
	return entries, cacheHits.Load(), cacheMisses.Load(), cacheBytesUsed.Load()
}

// cacheFlushAll empties every shard immediately — SIGUSR2's own action
// (see main's signal loop).
func cacheFlushAll() int {
	var cleared int
	for _, shard := range cacheShards {
		shard.mu.Lock()
		cleared += len(shard.items)
		shard.items = make(map[cacheKey]*cacheEntry)
		shard.order.Init()
		shard.mu.Unlock()
	}
	cacheBytesUsed.Store(0)
	flushFailures()
	return cleared
}

// ------------------------- Access list -------------------------

// accessReportPath is where the access report is written for the Access page.
const accessReportPath = "/var/lib/dnshived-dnsrelay/access-report.json"

var (
	accessM         atomic.Pointer[access.Matcher]
	accessRep       = access.NewReporter(0)
	accessDropped   atomic.Uint64
	accessWouldDrop atomic.Uint64
)

// applyAccess compiles c's access list and swaps it in. No list serves everyone.
func applyAccess(c Config) {
	if c.Access == nil {
		accessM.Store(nil)
		return
	}
	var always []netip.Addr
	for _, a := range c.AccessAlways {
		if ip, err := netip.ParseAddr(a); err == nil {
			always = append(always, ip)
		}
	}
	m, err := access.New(c.Access, always)
	if err != nil {
		logThrottled("access_list_invalid", "[ACCESS] access list ignored: %v", err)
		accessM.Store(nil)
		return
	}
	accessM.Store(m)
}

func accessEnforcing() bool { return accessM.Load().Enforcing() }

// accessPermits judges one source for DNS. In report mode it counts the source and lets it through.
func accessPermits(ip net.IP, ifName string) bool {
	m := accessM.Load()
	if m == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	dec := m.Check(access.DNS, addr)
	if dec.Allowed {
		return true
	}
	accessRep.Add(access.DNS, addr, time.Now())
	if !dec.Blocked && !m.Enforcing() {
		accessWouldDrop.Add(1)
		return true
	}
	accessDropped.Add(1)
	logThrottled("access_list:"+ifName, "[ACCESS] dropped DNS from %s on %s: the access list does not allow it", ip, ifName)
	return false
}

// ------------------------- Cache stats file -------------------------

// dnsRelayStatsPath is where statsFileLoop writes cacheStatsSnapshot.
const dnsRelayStatsPath = "/var/lib/dnshived-dnsrelay/stats.json"

// cacheStatsSnapshot is dnsRelayStatsPath's own on-disk shape.
type cacheStatsSnapshot struct {
	Entries       int     `json:"entries"`
	CacheSize     int     `json:"cache_size"`
	CacheMaxBytes int     `json:"cache_max_bytes,omitempty"`
	BytesUsed     int64   `json:"bytes_used"`
	Hits          uint64  `json:"hits"`
	Misses        uint64  `json:"misses"`
	HitRatePct    float64 `json:"hit_rate_pct"`
	Queries       uint64  `json:"queries"`
	Dropped       uint64  `json:"dropped"`
	RateLimited   uint64  `json:"rate_limited"`
	ForwardLimit  uint64  `json:"forward_limited"`
	IfaceWaiting  uint64  `json:"vlan_waiting_limited"`
	LocalAnswered uint64  `json:"local_answered"`
	Forwarded     uint64  `json:"forwarded"`
	UpstreamFails uint64  `json:"upstream_errors"`
	ACLDenied     uint64  `json:"acl_denied"`

	Servers []upstreamStat      `json:"servers"`
	VLANs   map[string]vlanStat `json:"vlans"`
	// Upstreams is the list in use. The daemon stops dnsmasq only once the relay reports it forwards itself.
	Upstreams *[]string `json:"upstreams,omitempty"`
	UpdatedAt string    `json:"updated_at"`
}

// buildCacheStatsSnapshot is writeStatsFile's own pure half.
func buildCacheStatsSnapshot() cacheStatsSnapshot {
	entries, hits, misses, bytesUsed := cacheStats()
	total := hits + misses
	hitRate := 0.0
	if total > 0 {
		hitRate = float64(hits) / float64(total) * 100
	}
	return cacheStatsSnapshot{
		Entries:       entries,
		CacheSize:     conf().CacheSize,
		CacheMaxBytes: conf().CacheMaxBytes,
		BytesUsed:     bytesUsed,
		Hits:          hits,
		Misses:        misses,
		HitRatePct:    hitRate,
		Queries:       queriesTotal.Load(),
		Dropped:       droppedTotal.Load(),
		RateLimited:   rateLimitedTotal.Load(),
		ForwardLimit:  forwardLimitedTotal.Load(),
		IfaceWaiting:  ifaceWaitingTotal.Load(),
		LocalAnswered: localAnsweredTotal.Load(),
		Forwarded:     forwardedTotal.Load(),
		UpstreamFails: upstreamErrors.Load(),
		ACLDenied:     aclDeniedTotal.Load(),
		Servers:       upstreamSnapshot(),
		VLANs:         vlanSnapshot(),
		Upstreams:     appliedUpstreams.Load(),
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
}

func writeCacheStatsSnapshot(snap cacheStatsSnapshot, path string) error {
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal cache stats: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename to %s: %w", path, err)
	}
	return nil
}

// writeStatsFile computes a fresh cacheStatsSnapshot and writes it to
// dnsRelayStatsPath.
func writeStatsFile() {
	if err := writeCacheStatsSnapshot(buildCacheStatsSnapshot(), dnsRelayStatsPath); err != nil {
		logThrottled("stats-file-write", "[STATS] %v", err)
	}
}

func statsFileLoop(ctx context.Context, interval time.Duration) {
	writeStatsFile()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			writeStatsFile()
		}
	}
}

// ------------------------- Upstream Client (single socket) -------------------------

type dnsResponse struct {
	packet []byte
	err    error
}

type upstreamClient struct {
	addr     *net.UDPAddr
	source   string
	conn     *net.UDPConn
	mu       sync.Mutex
	pending  map[uint16]chan *dnsResponse
	pendMu   sync.Mutex
	healthy  atomic.Bool
	lastFail atomic.Int64
}

func newUpstreamClient(addr *net.UDPAddr, source string) (*upstreamClient, error) {
	c, err := sourceDialer("udp", source).Dial("udp", addr.String())
	if err != nil {
		return nil, err
	}
	conn, ok := c.(*net.UDPConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("upstream %s: not a UDP socket", addr)
	}
	uc := &upstreamClient{
		addr:    addr,
		source:  source,
		conn:    conn,
		pending: make(map[uint16]chan *dnsResponse),
	}
	uc.healthy.Store(true)
	go uc.readLoop()
	return uc, nil
}

func (uc *upstreamClient) readLoop() {
	buf := make([]byte, conf().MaxPacketSize)
	for {
		n, err := uc.conn.Read(buf)
		if err != nil {
			closed := errors.Is(err, net.ErrClosed)
			if closed {
				uc.healthy.Store(false)
				uc.markFailure()
			}
			uc.failPending(err)
			if closed {
				return
			}
			// ICMP refused while the resolver restarts: the socket stays usable.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		resp := make([]byte, n)
		copy(resp, buf[:n])
		if len(resp) < 2 {
			continue
		}
		id := binary.BigEndian.Uint16(resp[0:2])
		uc.pendMu.Lock()
		ch, ok := uc.pending[id]
		if ok {
			delete(uc.pending, id)
			uc.pendMu.Unlock()
			ch <- &dnsResponse{packet: resp}
			close(ch)
		} else {
			uc.pendMu.Unlock()
		}
	}
}

func (uc *upstreamClient) failPending(err error) {
	uc.pendMu.Lock()
	defer uc.pendMu.Unlock()
	for id, ch := range uc.pending {
		ch <- &dnsResponse{err: err}
		close(ch)
		delete(uc.pending, id)
	}
}

// maxIDAllocAttempts bounds query's own collision-retry loop below.
const maxIDAllocAttempts = 16

func (uc *upstreamClient) query(modified []byte, timeout time.Duration) ([]byte, uint16, error) {
	ch := make(chan *dnsResponse, 1)
	uc.pendMu.Lock()
	id := binary.BigEndian.Uint16(modified[0:2])
	for attempt := 0; attempt < maxIDAllocAttempts; attempt++ {
		if _, exists := uc.pending[id]; !exists {
			break
		}
		id = randomUint16()
	}
	uc.pending[id] = ch
	uc.pendMu.Unlock()
	binary.BigEndian.PutUint16(modified[0:2], id)

	uc.mu.Lock()
	_, err := uc.conn.Write(modified)
	if errors.Is(err, syscall.ECONNREFUSED) {
		// A refusal left over from an earlier packet; this one was not sent.
		_, err = uc.conn.Write(modified)
	}
	uc.mu.Unlock()
	if err != nil {
		uc.pendMu.Lock()
		delete(uc.pending, id)
		uc.pendMu.Unlock()
		return nil, id, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		if resp.err != nil {
			return nil, id, resp.err
		}
		return resp.packet, id, nil
	case <-timer.C:
		// Before giving up, check if response just arrived
		select {
		case resp := <-ch:
			if resp.err != nil {
				return nil, id, resp.err
			}
			return resp.packet, id, nil
		default:
		}
		uc.pendMu.Lock()
		delete(uc.pending, id)
		uc.pendMu.Unlock()
		return nil, id, errUpstreamTimeout
	}
}

func (uc *upstreamClient) markFailure() {
	uc.healthy.Store(false)
	uc.lastFail.Store(time.Now().Unix())
}

func (uc *upstreamClient) isHealthy() bool { return uc.healthy.Load() }

// ------------------------- Upstream Pool -------------------------

type upstreamPool struct {
	addr    *net.UDPAddr
	source  string
	size    int
	clients []*upstreamClient
	mu      sync.RWMutex
	cancel  context.CancelFunc

	queries, failures, answeredMicros atomic.Uint64

	silent    atomic.Int32 // timeouts since the last reply
	lastProbe atomic.Int64
}

// close stops the pool's reaper and closes every socket; queries still waiting on them fail and the next one goes to
// the new pool.
func (p *upstreamPool) close() {
	p.cancel()
	p.mu.Lock()
	for _, c := range p.clients {
		_ = c.conn.Close()
	}
	p.mu.Unlock()
}

func newUpstreamPool(addr *net.UDPAddr, source string, size int, parent context.Context) (*upstreamPool, error) {
	ctx, cancel := context.WithCancel(parent)
	pool := &upstreamPool{addr: addr, source: source, size: size, cancel: cancel}
	for i := 0; i < size; i++ {
		uc, err := newUpstreamClient(addr, source)
		if err != nil {
			cancel()
			for _, c := range pool.clients {
				c.conn.Close()
			}
			return nil, err
		}
		pool.clients = append(pool.clients, uc)
	}
	go pool.reaper(ctx)
	return pool, nil
}

// reaper periodically replaces dead clients that have been unhealthy for
// >30s.
func (p *upstreamPool) reaper(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Collect dead indices under read lock
			p.mu.RLock()
			var deadIdx []int
			for i, c := range p.clients {
				if !c.isHealthy() && time.Since(time.Unix(c.lastFail.Load(), 0)) > 5*time.Second {
					deadIdx = append(deadIdx, i)
				}
			}
			p.mu.RUnlock()

			// Replace outside the lock
			for _, i := range deadIdx {
				newClient, err := newUpstreamClient(p.addr, p.source)
				if err == nil {
					p.mu.Lock()
					p.clients[i].conn.Close()
					p.clients[i] = newClient
					p.mu.Unlock()
				}
			}
		}
	}
}

func (p *upstreamPool) query(modified []byte, timeout time.Duration) ([]byte, uint16, error) {
	p.mu.RLock()
	healthy := make([]*upstreamClient, 0, len(p.clients))
	for _, c := range p.clients {
		if c.isHealthy() {
			healthy = append(healthy, c)
		}
	}
	p.mu.RUnlock()

	if len(healthy) == 0 {
		return nil, 0, fmt.Errorf("no healthy upstream socket")
	}

	start := time.Now()
	resp, id, err := healthy[int(randomUint16())%len(healthy)].query(modified, timeout)
	p.count(time.Since(start), err)
	switch {
	case err == nil:
		p.silent.Store(0)
	case errors.Is(err, errUpstreamTimeout), errors.Is(err, syscall.ECONNREFUSED):
		p.silent.Add(1)
	}
	return resp, id, err
}

func (p *upstreamPool) isHealthy() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, c := range p.clients {
		if c.isHealthy() {
			return true
		}
	}
	return false
}

// ------------------------- DNS Parsing Helpers -------------------------

func parseQuestion(msg []byte) (qname string, qtype, qclass uint16, ok bool) {
	if len(msg) < 12 {
		return "", 0, 0, false
	}
	offset := 12
	var labels []string
	for {
		if offset >= len(msg) {
			return "", 0, 0, false
		}
		labelLen := int(msg[offset])
		if labelLen == 0 {
			offset++
			break
		}
		if labelLen&0xC0 == 0xC0 {
			return "", 0, 0, false
		}
		if labelLen > 63 {
			return "", 0, 0, false
		}
		if offset+1+labelLen > len(msg) {
			return "", 0, 0, false
		}
		labels = append(labels, string(msg[offset+1:offset+1+labelLen]))
		offset += 1 + labelLen
	}
	if offset+4 > len(msg) {
		return "", 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(msg[offset : offset+2])
	qclass = binary.BigEndian.Uint16(msg[offset+2 : offset+4])
	qname = strings.Join(labels, ".")
	return qname, qtype, qclass, true
}

func parseRawQName(msg []byte) ([]byte, bool) {
	if len(msg) < 12 {
		return nil, false
	}
	offset := 12
	var raw []byte
	for {
		if offset >= len(msg) {
			return nil, false
		}
		labelLen := int(msg[offset])
		if labelLen == 0 {
			raw = append(raw, 0)
			return raw, true
		}
		if labelLen&0xC0 == 0xC0 {
			return nil, false
		}
		if labelLen > 63 {
			return nil, false
		}
		if offset+1+labelLen > len(msg) {
			return nil, false
		}
		raw = append(raw, msg[offset:offset+1+labelLen]...)
		offset += 1 + labelLen
	}
}

// skipName uses a jump counter, no map allocation
func skipName(pkt []byte, offset int) (int, bool) {
	steps := 0
	for {
		if steps > 128 {
			return 0, false
		}
		steps++
		if offset >= len(pkt) {
			return 0, false
		}
		labelLen := int(pkt[offset])
		if labelLen == 0 {
			return offset + 1, true
		}
		if labelLen&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[offset:offset+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return 0, false
			}
			offset = ptr
			continue
		}
		if labelLen > 63 {
			return 0, false
		}
		offset += 1 + labelLen
		if offset > len(pkt) {
			return 0, false
		}
	}
}

// nameWireLength returns how many bytes the name AT pkt[offset:] occupies
// IN PLACE.
func nameWireLength(pkt []byte, offset int) (int, bool) {
	start := offset
	steps := 0
	for {
		if steps > 128 {
			return 0, false
		}
		steps++
		if offset >= len(pkt) {
			return 0, false
		}
		labelLen := int(pkt[offset])
		if labelLen == 0 {
			return offset + 1 - start, true
		}
		if labelLen&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return 0, false
			}
			return offset + 2 - start, true
		}
		if labelLen > 63 {
			return 0, false
		}
		offset += 1 + labelLen
		if offset > len(pkt) {
			return 0, false
		}
	}
}

// skipRRName returns the offset immediately after the owner name of the
// resource record starting at offset (offset + nameWireLength).
func skipRRName(pkt []byte, offset int) (int, bool) {
	n, ok := nameWireLength(pkt, offset)
	if !ok {
		return 0, false
	}
	return offset + n, true
}

// extractName resolves the name at offset, following compression pointers.
func extractName(pkt []byte, offset int) (string, bool) {
	var labels []string
	steps := 0
	for {
		if steps > 128 {
			return "", false
		}
		steps++
		if offset >= len(pkt) {
			return "", false
		}
		labelLen := int(pkt[offset])
		if labelLen == 0 {
			break
		}
		if labelLen&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return "", false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[offset:offset+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return "", false
			}
			offset = ptr
			continue
		}
		if labelLen > 63 {
			return "", false
		}
		if offset+1+labelLen > len(pkt) {
			return "", false
		}
		labels = append(labels, string(pkt[offset+1:offset+1+labelLen]))
		offset += 1 + labelLen
	}
	return strings.Join(labels, "."), true
}

func hasOPT(resp []byte) bool {
	if len(resp) < 12 {
		return false
	}
	offset := 12
	qdcount := int(binary.BigEndian.Uint16(resp[4:6]))
	for i := 0; i < qdcount; i++ {
		off, ok := skipName(resp, offset)
		if !ok {
			return false
		}
		offset = off + 4
		if offset > len(resp) {
			return false
		}
	}
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	nscount := int(binary.BigEndian.Uint16(resp[8:10]))
	for i := 0; i < ancount; i++ {
		off, ok := skipRRName(resp, offset)
		if !ok {
			return false
		}
		offset = off
		if offset+10 > len(resp) {
			return false
		}
		rdlen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
		offset += 10 + rdlen
	}
	for i := 0; i < nscount; i++ {
		off, ok := skipRRName(resp, offset)
		if !ok {
			return false
		}
		offset = off
		if offset+10 > len(resp) {
			return false
		}
		rdlen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
		offset += 10 + rdlen
	}
	arcount := int(binary.BigEndian.Uint16(resp[10:12]))
	for i := 0; i < arcount; i++ {
		off, ok := skipRRName(resp, offset)
		if !ok {
			return false
		}
		offset = off
		if offset+10 > len(resp) {
			return false
		}
		typ := binary.BigEndian.Uint16(resp[offset : offset+2])
		if typ == 41 {
			return true
		}
		rdlen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
		offset += 10 + rdlen
	}
	return false
}

func getMinTTL(resp []byte) uint32 {
	if len(resp) < 12 {
		return 0
	}
	qdcount := int(binary.BigEndian.Uint16(resp[4:6]))
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	offset := 12
	for i := 0; i < qdcount; i++ {
		off, ok := skipName(resp, offset)
		if !ok {
			return 0
		}
		offset = off + 4
		if offset > len(resp) {
			return 0
		}
	}
	minTTL := uint32(0xFFFFFFFF)
	for i := 0; i < ancount; i++ {
		off, ok := skipRRName(resp, offset)
		if !ok {
			return 0
		}
		offset = off
		if offset+10 > len(resp) {
			return 0
		}
		ttl := binary.BigEndian.Uint32(resp[offset+4 : offset+8])
		if ttl < minTTL {
			minTTL = ttl
		}
		rdlen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
		offset += 10 + rdlen
	}
	if minTTL == 0xFFFFFFFF {
		return 0
	}
	return minTTL
}

func isCacheableType(qtype uint16) bool {
	switch qtype {
	case 0, typeOPT, 251, 252, 255: // not a question for data, zone transfers, ANY
		return false
	default:
		return true
	}
}

func makeServFail(query []byte) []byte { return errorReply(query, 2) }

// makeRefused builds a real REFUSED (RCODE 5) response.
func makeRefused(query []byte) []byte { return errorReply(query, 5) }

func encodeName(name string) ([]byte, error) {
	if name == "" {
		return []byte{0}, nil
	}
	var buf bytes.Buffer
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			continue // tolerate a stray empty label (e.g. an already-trimmed trailing dot)
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("label %q exceeds 63 bytes", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	if buf.Len() > 255 {
		return nil, fmt.Errorf("encoded name %q exceeds 255 bytes", name)
	}
	return buf.Bytes(), nil
}

// questionEndOffset returns the byte offset immediately after msg's first
// question's qtype+qclass fields.
func questionEndOffset(msg []byte) (int, bool) {
	off, ok := skipName(msg, 12)
	if !ok {
		return 0, false
	}
	off += 4 // qtype + qclass
	if off > len(msg) {
		return 0, false
	}
	return off, true
}

// buildRewrittenQuery builds a copy of query with its question's own QNAME
// replaced by newName (qtype/qclass unchanged).
func buildRewrittenQuery(query []byte, qnameEnd int, newName string, qtype, qclass uint16) ([]byte, error) {
	encoded, err := encodeName(newName)
	if err != nil {
		return nil, err
	}
	rest := query[qnameEnd:]
	out := make([]byte, 12+len(encoded)+4+len(rest))
	copy(out[:12], query[:12])
	off := 12
	copy(out[off:], encoded)
	off += len(encoded)
	binary.BigEndian.PutUint16(out[off:off+2], qtype)
	binary.BigEndian.PutUint16(out[off+2:off+4], qclass)
	off += 4
	copy(out[off:], rest)
	return out, nil
}

// parseRR decodes one resource record starting at offset.
func parseRR(pkt []byte, offset int) (owner string, rtype, rclass uint16, ttl uint32, rdata []byte, next int, ok bool) {
	owner, ok = extractName(pkt, offset)
	if !ok {
		return
	}
	nameEnd, ok2 := skipRRName(pkt, offset)
	if !ok2 || nameEnd+10 > len(pkt) {
		ok = false
		return
	}
	rtype = binary.BigEndian.Uint16(pkt[nameEnd : nameEnd+2])
	rclass = binary.BigEndian.Uint16(pkt[nameEnd+2 : nameEnd+4])
	ttl = binary.BigEndian.Uint32(pkt[nameEnd+4 : nameEnd+8])
	rdlen := int(binary.BigEndian.Uint16(pkt[nameEnd+8 : nameEnd+10]))
	rdataStart := nameEnd + 10
	if rdataStart+rdlen > len(pkt) {
		ok = false
		return
	}
	rdata = pkt[rdataStart : rdataStart+rdlen]
	next = rdataStart + rdlen
	ok = true
	return
}

func rewriteResponseNames(resp []byte, fromLower, to string) ([]byte, error) {
	if len(resp) < 12 {
		return nil, fmt.Errorf("response too short")
	}
	qdcount := int(binary.BigEndian.Uint16(resp[4:6]))
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	nscount := int(binary.BigEndian.Uint16(resp[8:10]))
	arcount := int(binary.BigEndian.Uint16(resp[10:12]))

	var out bytes.Buffer
	out.Write(resp[0:12])

	rewriteIfMatch := func(name string) string {
		if strings.EqualFold(name, fromLower) {
			return to
		}
		return name
	}

	offset := 12
	for i := 0; i < qdcount; i++ {
		name, ok := extractName(resp, offset)
		if !ok {
			return nil, fmt.Errorf("bad question name")
		}
		nameEnd, ok := skipName(resp, offset)
		if !ok || nameEnd+4 > len(resp) {
			return nil, fmt.Errorf("bad question")
		}
		qtype := binary.BigEndian.Uint16(resp[nameEnd : nameEnd+2])
		qclass := binary.BigEndian.Uint16(resp[nameEnd+2 : nameEnd+4])
		encoded, err := encodeName(rewriteIfMatch(name))
		if err != nil {
			return nil, err
		}
		out.Write(encoded)
		var tmp [4]byte
		binary.BigEndian.PutUint16(tmp[0:2], qtype)
		binary.BigEndian.PutUint16(tmp[2:4], qclass)
		out.Write(tmp[:])
		offset = nameEnd + 4
	}

	for _, count := range []int{ancount, nscount, arcount} {
		for i := 0; i < count; i++ {
			owner, rtype, rclass, ttl, rdata, next, ok := parseRR(resp, offset)
			if !ok {
				return nil, fmt.Errorf("bad resource record")
			}
			encoded, err := encodeName(rewriteIfMatch(owner))
			if err != nil {
				return nil, err
			}
			out.Write(encoded)
			var tmp [10]byte
			binary.BigEndian.PutUint16(tmp[0:2], rtype)
			binary.BigEndian.PutUint16(tmp[2:4], rclass)
			binary.BigEndian.PutUint32(tmp[4:8], ttl)
			binary.BigEndian.PutUint16(tmp[8:10], uint16(len(rdata)))
			out.Write(tmp[:])
			out.Write(rdata)
			offset = next
		}
	}

	return out.Bytes(), nil
}

// makeSynthesizedAnswer builds a locally-synthesized NOERROR response for
// a matched RewriteRule Answer action.
func makeSynthesizedAnswer(query []byte, qnameEnd int, ip net.IP, ttl uint32, hasRecord bool) []byte {
	question := query[12:qnameEnd]
	var out bytes.Buffer
	var hdr [12]byte
	copy(hdr[0:2], query[0:2]) // echo the client's own ID
	flags := uint16(0x8000)    // QR=1, RCODE=NOERROR
	if binary.BigEndian.Uint16(query[2:4])&0x0100 != 0 {
		flags |= 0x0080 | 0x0100 // echo RD, set RA (we're answering authoritatively for this one name)
	}
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1) // qdcount
	var ancount uint16
	if hasRecord {
		ancount = 1
	}
	binary.BigEndian.PutUint16(hdr[6:8], ancount)
	out.Write(hdr[:])
	out.Write(question)
	if hasRecord {
		out.Write([]byte{0xC0, 0x0C})
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], 1) // TYPE A
		binary.BigEndian.PutUint16(rr[2:4], 1) // CLASS IN
		binary.BigEndian.PutUint32(rr[4:8], ttl)
		binary.BigEndian.PutUint16(rr[8:10], 4) // RDLENGTH
		out.Write(rr[:])
		out.Write(ip.To4())
	}
	return out.Bytes()
}

// rewriteDecision is the resolved outcome of matching an interface's ACL
// rewrite rules against one query.
type rewriteDecision struct {
	// answer is non-nil when an Answer rule matched.
	answer    net.IP
	answerTTL uint32
	// hasRecord is true only when the query's own qtype is A (1) — see
	// makeSynthesizedAnswer.
	hasRecord bool
	// rewritten is true when a Rewrite rule matched.
	rewritten   bool
	targetLower string
}

func matchRewrite(acl *resolvedACL, qnameLower string, qtype uint16) rewriteDecision {
	if acl == nil {
		return rewriteDecision{}
	}
	for i := range acl.rewrites {
		r := &acl.rewrites[i]
		if !r.matches(qnameLower) {
			continue
		}
		if r.answer != nil {
			return rewriteDecision{answer: r.answer, answerTTL: r.ttl, hasRecord: qtype == 1}
		}
		return rewriteDecision{rewritten: true, targetLower: r.target(qnameLower)}
	}
	return rewriteDecision{}
}

func validateDNSQuery(msg []byte) bool {
	if len(msg) < 12 {
		return false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 {
		return false
	}
	if (flags>>11)&0xF != 0 {
		return false
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return false
	}
	_, _, _, ok := parseQuestion(msg)
	return ok
}

func validateDNSResponse(resp []byte, expectedID uint16, qname string, qtype, qclass uint16) bool {
	if len(resp) < 12 {
		return false
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		return false
	}
	if (flags>>11)&0xF != 0 {
		return false
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 {
		return false
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectedID {
		return false
	}
	rName, rType, rClass, ok := parseQuestion(resp)
	if !ok {
		return false
	}
	if !strings.EqualFold(rName, qname) || rType != qtype || rClass != qclass {
		return false
	}
	ancount := binary.BigEndian.Uint16(resp[6:8])
	if ancount > 0 {
		offset := 12
		qdcount := int(binary.BigEndian.Uint16(resp[4:6]))
		for i := 0; i < qdcount; i++ {
			off, ok := skipName(resp, offset)
			if !ok {
				return false
			}
			offset = off + 4
			if offset > len(resp) {
				return false
			}
		}
		owner, ok := extractName(resp, offset)
		if !ok || !strings.EqualFold(owner, qname) {
			return false
		}
	}
	return true
}

func decrementTTLs(resp []byte, seconds uint32) {
	if len(resp) < 12 {
		return
	}
	qdcount := int(binary.BigEndian.Uint16(resp[4:6]))
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	nscount := int(binary.BigEndian.Uint16(resp[8:10]))
	arcount := int(binary.BigEndian.Uint16(resp[10:12]))

	offset := 12
	for i := 0; i < qdcount; i++ {
		off, ok := skipName(resp, offset)
		if !ok {
			return
		}
		offset = off + 4
		if offset > len(resp) {
			return
		}
	}

	for _, count := range []int{ancount, nscount, arcount} {
		for i := 0; i < count; i++ {
			off, ok := skipRRName(resp, offset)
			if !ok {
				return
			}
			offset = off
			if offset+10 > len(resp) {
				return
			}
			rrType := binary.BigEndian.Uint16(resp[offset : offset+2])
			const typeOPT = 41
			if rrType != typeOPT {
				ttl := binary.BigEndian.Uint32(resp[offset+4 : offset+8])
				if ttl > seconds {
					ttl -= seconds
				} else {
					ttl = 0
				}
				binary.BigEndian.PutUint32(resp[offset+4:offset+8], ttl)
			}
			rdlen := int(binary.BigEndian.Uint16(resp[offset+8 : offset+10]))
			offset += 10 + rdlen
			if offset > len(resp) {
				return
			}
		}
	}
}

// ------------------------- Network Helpers -------------------------

// reuseAddrControl sets SO_REUSEADDR on every socket this relay opens
// (both UDP and TCP, per-address).
func reuseAddrControl(network, address string, c syscall.RawConn) error {
	var innerErr error
	err := c.Control(func(fd uintptr) {
		innerErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	})
	if err != nil {
		return err
	}
	return innerErr
}

// listenPort extracts just the :port suffix of cfg.ListenAddr.
func listenPort() (int, error) {
	_, portStr, err := net.SplitHostPort(conf().ListenAddr)
	if err != nil {
		return 0, fmt.Errorf("parse listen_addr %q: %w", conf().ListenAddr, err)
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return 0, fmt.Errorf("parse listen_addr port %q: %w", portStr, err)
	}
	return port, nil
}

// openAddrSocket binds one UDP+TCP socket pair to ip:port.
func openAddrSocket(ip net.IP, ifIndex int, info *ifaceInfo, port int) (*addrSocket, error) {
	udpAddr := &net.UDPAddr{IP: ip, Port: port}
	lc := net.ListenConfig{Control: reuseAddrControl}
	pc, err := lc.ListenPacket(context.Background(), "udp4", udpAddr.String())
	if err != nil {
		return nil, fmt.Errorf("udp bind %s: %w", udpAddr, err)
	}
	udpConn := pc.(*net.UDPConn)

	tcpAddr := &net.TCPAddr{IP: ip, Port: port}
	tl, err := lc.Listen(context.Background(), "tcp4", tcpAddr.String())
	if err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("tcp bind %s: %w", tcpAddr, err)
	}
	tcpLn := tl.(*net.TCPListener)

	sock := &addrSocket{ip: ip, ifIndex: ifIndex, udpConn: udpConn, tcpLn: tcpLn}
	sock.ifInfo.Store(info)
	return sock, nil
}

// closeAddrSocket closes both halves of sock.
func closeAddrSocket(sock *addrSocket) {
	sock.udpConn.Close()
	sock.tcpLn.Close()
}

// reconcileAddrSockets acquires reconcileMu and delegates to
// reconcileAddrSocketsLocked.
func reconcileAddrSockets() {
	reconcileMu.Lock()
	defer reconcileMu.Unlock()
	reconcileAddrSocketsLocked()
}

func reconcileAddrSocketsLocked() {
	type desiredAddr struct {
		ip      net.IP
		ifIndex int
		info    *ifaceInfo
	}
	desired := make(map[uint32]desiredAddr)

	ifaces := allowedIfaces.Load()
	if ifaces != nil && len(*ifaces) > 0 {
		// One address dump for every interface; asking per interface made
		// each pass cost interfaces x interfaces.
		addrsByIndex, err := netsnap.TakeAddrs()
		if err != nil {
			logger.Printf("[SOCKET] cannot read the interface addresses: %v — keeping the open sockets this tick", err)
			return
		}
		for idx, info := range *ifaces {
			for _, a := range addrsByIndex[idx] {
				ipNet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				v4 := ipNet.IP.To4()
				if v4 == nil {
					continue
				}
				desired[ipToUint32(v4)] = desiredAddr{ip: v4, ifIndex: idx, info: info}
			}
		}
	}

	if openSockets == nil {
		openSockets = make(map[uint32]*addrSocket)
	}

	var removed, added []string
	for key, sock := range openSockets {
		if _, ok := desired[key]; !ok {
			closeAddrSocket(sock)
			delete(openSockets, key)
			removed = append(removed, sock.ip.String())
		}
	}

	port, err := listenPort()
	if err != nil {
		logger.Printf("[SOCKET] %v — cannot open any new address socket this tick", err)
		port = -1
	}

	for key, d := range desired {
		if existing, ok := openSockets[key]; ok {
			existing.ifInfo.Store(d.info) // pick up a fresh ACL/subnet without reopening the socket
			continue
		}
		if port < 0 {
			continue
		}
		sock, err := openAddrSocket(d.ip, d.ifIndex, d.info, port)
		if err != nil {
			logger.Printf("[SOCKET] %v", err)
			continue
		}
		openSockets[key] = sock
		udpReaderWG.Add(1)
		go udpReadLoopForSocket(sock)
		go tcpAcceptLoopForSocket(sock)
		added = append(added, d.ip.String())
	}

	if len(added) > 0 || len(removed) > 0 {
		logger.Printf("[SOCKET] reconciled: %d added %v, %d removed %v (now %d address(es) bound)",
			len(added), added, len(removed), removed, len(openSockets))
	}
}

// addrSocketReconcileLoop drives reconcileAddrSockets, reading the interval from the running configuration each round
// until ctx is done.
func addrSocketReconcileLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(conf().AddrRefreshInterval.D()):
			reconcileAddrSockets()
		}
	}
}

// buildIfaceInfo resolves one interface name into its current ifIndex and
// a fresh *ifaceInfo (own subnet, derived from whichever IPv4 address
// happens to be first).
// snap is one netsnap of the whole pass: looking each interface up on its own read every interface of the host
// each time (83 s for 610 scope interfaces).
func buildIfaceInfo(name string, snap *netsnap.Snapshot) (int, *ifaceInfo, error) {
	iface, found := snap.ByName(name)
	if !found {
		return 0, nil, fmt.Errorf("interface not found: %s", name)
	}
	var subnet *net.IPNet
	for _, a := range iface.Addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if ipNet.IP.To4() != nil {
				subnet = ipNet
				break
			}
		}
	}
	if subnet == nil {
		return 0, nil, fmt.Errorf("no IPv4 address on interface %s", name)
	}
	acl, err := resolveACL(name)
	if err != nil {
		return 0, nil, fmt.Errorf("interface %q ACL: %w", name, err)
	}
	scaleLimits(acl, name, subnet)
	return iface.Index, &ifaceInfo{name: name, subnet: subnet, acl: acl}, nil
}

func reconfigureInterfaces(newNames []string) bool {
	reconcileMu.Lock()
	defer reconcileMu.Unlock()

	oldIfaces := allowedIfaces.Load()
	oldByName := make(map[string]bool)
	if oldIfaces != nil {
		for _, info := range *oldIfaces {
			oldByName[info.name] = true
		}
	}

	snap, err := netsnap.Take()
	if err != nil {
		logger.Printf("[RELOAD] refusing: cannot read the interfaces: %v — keeping the current set", err)
		return false
	}
	next := make(map[int]*ifaceInfo, len(newNames))
	var added, unchanged, failed []string
	seenNames := make(map[string]bool, len(newNames))

	for _, name := range newNames {
		seenNames[name] = true
		idx, info, err := buildIfaceInfo(name, snap)
		if err != nil {
			logger.Printf("[RELOAD] %v (keeping this interface out of the allowed set)", err)
			failed = append(failed, name)
			continue
		}
		next[idx] = info
		if oldByName[name] {
			unchanged = append(unchanged, name)
		} else {
			added = append(added, name)
		}
	}

	var removed []string
	for name := range oldByName {
		if !seenNames[name] {
			removed = append(removed, name)
		}
	}

	if len(next) == 0 {
		logger.Printf("[RELOAD] refusing: new config resolved zero usable interface(s) out of %d requested — keeping current %d interface(s)",
			len(newNames), len(oldByName))
		return false
	}

	allowedIfaces.Store(&next)
	reconcileAddrSocketsLocked()

	logger.Printf("[RELOAD] applied: %d added %v, %d removed %v, %d unchanged, %d failed %v (now %d interface(s) allowed)",
		len(added), added, len(removed), removed, len(unchanged), len(failed), failed, len(next))
	return true
}

// restartOnly lists the settings that are read once when the process starts: the listen port the sockets are bound
// to, the log file and the size of the packet buffers. A reload keeps the running value of these and says so.
var restartOnly = map[string]bool{"listen_addr": true, "log_file": true, "max_packet_size": true}

// reloadConfig re-reads configPath and applies it without stopping service: the new configuration is parsed and
// validated as a whole first, a bad one changes nothing, and every setting not in restartOnly takes effect at once.
func reloadConfig(configPath string) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		logger.Printf("[RELOAD] read config: %v (keeping the running configuration, nothing changed)", err)
		return
	}
	next, err := parseConfig(data)
	if err != nil {
		logger.Printf("[RELOAD] parse config: %v (keeping the running configuration, nothing changed)", err)
		return
	}
	old := conf()
	var kept []string
	if next.ListenAddr != old.ListenAddr {
		next.ListenAddr = old.ListenAddr
		kept = append(kept, "listen_addr")
	}
	if next.LogFile != old.LogFile {
		next.LogFile = old.LogFile
		kept = append(kept, "log_file")
	}
	if next.MaxPacketSize != old.MaxPacketSize {
		next.MaxPacketSize = old.MaxPacketSize
		kept = append(kept, "max_packet_size")
	}
	applyAccess(*next)
	setTablePath(next.TableFile)
	setFeedSocket(shutdownCtx, next.FeedSocket)
	cfgPtr.Store(next)
	if !reconfigureInterfaces(next.AllowedInterfaces) {
		cfgPtr.Store(old)
		return
	}
	setLocalReverse(next)
	if err := applyUpstreams(shutdownCtx, next); err != nil {
		logger.Printf("[RELOAD] upstreams: %v (the running upstreams stay)", err)
	}
	if len(kept) > 0 {
		logger.Printf("[RELOAD] needs a restart, running value kept: %s", strings.Join(kept, ", "))
	}
	writeStatsFile()
	logger.Printf("[RELOAD] configuration applied")
}

func randomUint16() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint16(b[:])
	}
	return uint16(time.Now().UnixNano() & 0xFFFF)
}

func forwardTCP(upstream *net.UDPAddr, source string, query []byte, timeout time.Duration) ([]byte, error) {
	d := sourceDialer("tcp", source)
	d.Timeout = timeout
	conn, err := d.Dial("tcp", upstream.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	if len(query) > 65535 {
		return nil, fmt.Errorf("DNS query too large")
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > conf().MaxPacketSize {
		return nil, fmt.Errorf("invalid TCP response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// sendUDPReply writes resp back to client on conn.
func sendUDPReply(conn *net.UDPConn, client *net.UDPAddr, resp []byte) {
	if _, err := conn.WriteToUDP(resp, client); err != nil {
		logger.Printf("UDP write error: %v", err)
		upstreamErrors.Add(1)
		return
	}
	repliesSent.Add(1)
}

func conf() *Config { return cfgPtr.Load() }

var ifaceWaitingTotal atomic.Uint64

var reverseNets atomic.Pointer[[]netip.Prefix]

func localReverse() []netip.Prefix {
	if p := reverseNets.Load(); p != nil {
		return *p
	}
	return nil
}

func setLocalReverse(c *Config) {
	nets := parsePrefixes(c.LocalReverse)
	reverseNets.Store(&nets)
}

func logQuery(proto, qname string, qtype uint16, client net.IP) {
	if c := conf(); c != nil && c.QueryLog {
		logger.Printf("query %s %q type %d from %s", proto, qname, qtype, client)
	}
}

func pools() []*upstreamPool {
	if p := upstreamPools.Load(); p != nil {
		return *p
	}
	return nil
}

func acquireOutstanding() bool {
	if outstandingQueries.Add(1) > int64(conf().MaxOutstanding) {
		outstandingQueries.Add(-1)
		return false
	}
	return true
}

func releaseOutstanding() {
	outstandingQueries.Add(-1)
}

// ------------------------- UDP Worker -------------------------

type udpJob struct {
	conn   *net.UDPConn
	packet []byte
	client *net.UDPAddr
	acl    *resolvedACL
}

func udpWorker(wg *sync.WaitGroup, jobs <-chan udpJob) {
	defer wg.Done()
	for job := range jobs {
		runUDPJob(job)
	}
}

func runUDPJob(job udpJob) {
	defer putPacketBuffer(job.packet)
	defer recoverQuery()
	processUDPQuery(job.conn, job.packet, job.client, job.acl)
}

// udpReadLoopForSocket is the read loop for exactly one addrSocket's UDP
// half.
func udpReadLoopForSocket(sock *addrSocket) {
	defer udpReaderWG.Done()
	buf := make([]byte, conf().MaxPacketSize)
	for {
		n, remoteAddr, err := sock.udpConn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			logThrottled("udp_read_error", "UDP read error: %v", err)
			continue
		}
		info := sock.ifInfo.Load()
		if info.subnet != nil && !info.subnet.Contains(remoteAddr.IP) {
			droppedTotal.Add(1)
			continue
		}
		if !accessPermits(remoteAddr.IP, info.name) {
			droppedTotal.Add(1)
			continue
		}
		if !isAllowed(remoteAddr.IP, info.acl.rateLimit, info.acl.rateBurst, info.acl.rateLimitScope) {
			droppedTotal.Add(1)
			rateLimitedTotal.Add(1)
			countersFor(info.name).rateLimited.Add(1)
			logThrottled("rate_limit:"+info.name, "[RATELIMIT] dropped UDP query from %s on %s: rate limit exceeded (%d/s burst %d, scope=%s)",
				remoteAddr.IP, info.name, info.acl.rateLimit, info.acl.rateBurst, info.acl.rateLimitScope)
			continue
		}
		if !ifaceAllowed(sock.ifIndex, info.acl.interfaceRateLimit, info.acl.interfaceRateBurst) {
			droppedTotal.Add(1)
			rateLimitedTotal.Add(1)
			countersFor(info.name).rateLimited.Add(1)
			logThrottled("iface_rate_limit:"+info.name, "[RATELIMIT] dropped UDP query on %s: interface aggregate rate limit exceeded (%d/s burst %d)",
				info.name, info.acl.interfaceRateLimit, info.acl.interfaceRateBurst)
			continue
		}
		queriesTotal.Add(1)
		countersFor(info.name).queries.Add(1)

		packet := getPacketBuffer()
		packet = packet[:n]
		copy(packet, buf[:n])

		client := &net.UDPAddr{IP: append(net.IP(nil), remoteAddr.IP...), Port: remoteAddr.Port, Zone: remoteAddr.Zone}

		job := udpJob{conn: sock.udpConn, packet: packet, client: client, acl: info.acl}
		select {
		case jobs <- job:
		default:
			droppedTotal.Add(1)
			putPacketBuffer(packet)
		}
	}
}

func processUDPQuery(conn *net.UDPConn, packet []byte, client *net.UDPAddr, acl *resolvedACL) {
	if !validateDNSQuery(packet) {
		droppedTotal.Add(1)
		if resp := queryProblem(packet); resp != nil {
			sendUDPReply(conn, client, withOPT(resp, packet))
		}
		return
	}
	qname, qtype, qclass, _ := parseQuestion(packet)
	rawQName, _ := parseRawQName(packet)
	logQuery("udp", qname, qtype, client.IP)

	if aclDenies(acl, qname, qtype) {
		aclDeniedTotal.Add(1)
		sendUDPReply(conn, client, makeRefused(packet))
		return
	}
	if resp, ok := haikuReply(packet, qname, qtype, qclass); ok {
		localAnsweredTotal.Add(1)
		sendUDPReply(conn, client, resp)
		return
	}

	qnameLower := strings.ToLower(qname)
	decision := matchRewrite(acl, qnameLower, qtype)
	if decision.answer != nil {
		rewriteAnsweredTotal.Add(1)
		qnameEnd, ok := questionEndOffset(packet)
		if !ok {
			droppedTotal.Add(1)
			return
		}
		sendUDPReply(conn, client, withOPT(makeSynthesizedAnswer(packet, qnameEnd, decision.answer, decision.answerTTL, decision.hasRecord), packet))
		return
	}

	held := false
	if t := localTable.Load(); t != nil && !decision.rewritten {
		var stack [1500]byte
		resp, st := t.Respond(packet, stack[:0], false)
		if st == dnsanswer.Answered {
			localAnsweredTotal.Add(1)
			sendUDPReply(conn, client, resp)
			return
		}
		held = st == dnsanswer.ForwardHeld || isHeldAbove(strings.ToLower(qname))
	}

	forwardQName := qname
	forwardQNameLower := qnameLower
	if decision.rewritten {
		forwardQName = decision.targetLower
		forwardQNameLower = decision.targetLower
	}
	rawForwardName := rawQName
	if decision.rewritten {
		encoded, err := encodeName(forwardQNameLower)
		if err != nil {
			droppedTotal.Add(1)
			return
		}
		rawForwardName = encoded
	}

	opts := readQuery(packet)
	if resp, ok := answerHere(packet, forwardQNameLower, qtype, held, localReverse()); ok && !decision.rewritten {
		resp = withOPT(resp, packet)
		localAnsweredTotal.Add(1)
		sendUDPReply(conn, client, forClient(resp, packet, opts, true, false))
		return
	}
	cacheKey := cacheKey{qnameRaw: string(bytes.ToLower(rawForwardName)), qtype: qtype, qclass: qclass, do: opts.do, cd: opts.cd}

	if isCacheableType(qtype) && !opts.noCache {
		if resp, found := cacheGet(cacheKey); found {
			cacheHits.Add(1)
			binary.BigEndian.PutUint16(resp[0:2], binary.BigEndian.Uint16(packet[0:2]))
			flags := binary.BigEndian.Uint16(resp[2:4])
			flags &^= 0x0020
			binary.BigEndian.PutUint16(resp[2:4], flags)
			if decision.rewritten {
				translated, err := rewriteResponseNames(resp, forwardQNameLower, qname)
				if err != nil {
					sendUDPReply(conn, client, makeServFail(packet))
					return
				}
				resp = translated
				rewriteForwardedTotal.Add(1)
			}
			if held {
				asNoData(resp)
			}
			sendUDPReply(conn, client, forClient(resp, packet, opts, true, decision.rewritten))
			return
		}
		cacheMisses.Add(1)
	}
	if rcode, ok := cachedFailure(cacheKey, time.Now()); ok && !opts.noCache && questionIsRecursive(packet) {
		sendUDPReply(conn, client, errorReply(packet, rcode))
		return
	}

	if !forwardAllowed(client.IP) {
		droppedTotal.Add(1)
		forwardLimitedTotal.Add(1)
		logThrottled("forward_rate", "[RATELIMIT] dropped query from %s: more than %d queries/s for the resolver (burst %d)",
			client.IP, conf().ForwardRateLimit, conf().ForwardRateBurst)
		return
	}
	releaseIface, ok := acquireIfaceForward(acl)
	if !ok {
		droppedTotal.Add(1)
		ifaceWaitingTotal.Add(1)
		acl.counters.waitingLimited.Add(1)
		logThrottled("iface_waiting:"+client.IP.Mask(net.CIDRMask(24, 32)).String(), "[RATELIMIT] dropped query from %s: its VLAN already has %d queries waiting at the resolver", client.IP, acl.forwardCap)
		return
	}
	releaseClient, ok := acquireForward(client.IP)
	if !ok {
		releaseIface()
		droppedTotal.Add(1)
		return
	}
	release := func() { releaseClient(); releaseIface() }
	// The wait for the resolver must not hold a worker: local and cached answers would queue behind it.
	f := udpForward{conn: conn, packet: bytes.Clone(packet), client: client, decision: decision, key: cacheKey,
		qname: qname, forwardQName: forwardQName, forwardQNameLower: forwardQNameLower, qtype: qtype, qclass: qclass, held: held}
	forwardWG.Add(1)
	go func() {
		defer forwardWG.Done()
		defer release()
		defer recoverQuery()
		f.run()
	}()
}

type udpForward struct {
	conn                                   *net.UDPConn
	packet                                 []byte
	client                                 *net.UDPAddr
	decision                               rewriteDecision
	key                                    cacheKey
	qname, forwardQName, forwardQNameLower string
	qtype, qclass                          uint16
	held                                   bool
}

func (f udpForward) run() {
	conn, packet, client, decision, cacheKey := f.conn, f.packet, f.client, f.decision, f.key
	qname, forwardQName, forwardQNameLower := f.qname, f.forwardQName, f.forwardQNameLower
	qtype, qclass, held := f.qtype, f.qclass, f.held

	originalID := binary.BigEndian.Uint16(packet[0:2])
	newID := randomUint16()
	var modified []byte
	if decision.rewritten {
		qnameEnd, ok := questionEndOffset(packet)
		if !ok {
			droppedTotal.Add(1)
			return
		}
		built, err := buildRewrittenQuery(packet, qnameEnd, forwardQNameLower, qtype, qclass)
		if err != nil {
			droppedTotal.Add(1)
			return
		}
		modified = built
	} else {
		modified = make([]byte, len(packet))
		copy(modified, packet)
	}
	binary.BigEndian.PutUint16(modified[0:2], newID)

	var lastErr error
	for _, pool := range orderedPools(time.Now(), upstreamsFor(forwardQNameLower)) {
		resp, usedID, err := pool.query(modified, conf().Timeout.D())
		if err != nil {
			upstreamErrors.Add(1)
			lastErr = err
			continue
		}
		if !validateDNSResponse(resp, usedID, forwardQName, qtype, qclass) {
			upstreamErrors.Add(1)
			lastErr = fmt.Errorf("invalid response")
			continue
		}
		flags := binary.BigEndian.Uint16(resp[2:4])
		flags &^= 0x0020
		binary.BigEndian.PutUint16(resp[2:4], flags)

		if isTruncated(resp) {
			tcpQuery := packet
			if decision.rewritten {
				tcpQuery = make([]byte, len(modified))
				copy(tcpQuery, modified)
				binary.BigEndian.PutUint16(tcpQuery[0:2], originalID)
			}
			tcpResp, err := forwardTCP(pool.addr, pool.source, tcpQuery, conf().TCPTimeout.D())
			if err == nil {
				if validateDNSResponse(tcpResp, originalID, forwardQName, qtype, qclass) {
					resp = tcpResp
					flags = binary.BigEndian.Uint16(resp[2:4])
					flags &^= 0x0020
					binary.BigEndian.PutUint16(resp[2:4], flags)
				}
			}
		}

		binary.BigEndian.PutUint16(resp[0:2], originalID)

		if !readQuery(packet).noCache {
			noteOutcome(cacheKey, packet, resp)
			if stored, ttl, ok := cacheForm(resp, qtype); ok {
				cacheSet(cacheKey, stored, ttl)
			}
		}

		if decision.rewritten {
			translated, err := rewriteResponseNames(resp, forwardQNameLower, qname)
			if err != nil {
				sendUDPReply(conn, client, makeServFail(packet))
				return
			}
			resp = translated
			rewriteForwardedTotal.Add(1)
		}

		if held {
			asNoData(resp)
		}
		sendUDPReply(conn, client, resp)
		forwardedTotal.Add(1)
		return
	}

	if lastErr != nil {
		logThrottled("upstreams_failed", "[ERROR] All upstreams failed for %q: %v", qname, lastErr)
		if !readQuery(packet).noCache {
			noteOutcome(cacheKey, packet, nil)
		}
	}
	servfail := makeServFail(packet)
	sendUDPReply(conn, client, servfail)
}

func isTruncated(resp []byte) bool {
	if len(resp) < 4 {
		return false
	}
	return binary.BigEndian.Uint16(resp[2:4])&0x0200 != 0
}

// ------------------------- TCP Handling -------------------------

// tcpAcceptLoopForSocket is the accept loop for exactly one addrSocket's
// TCP half.
func tcpAcceptLoopForSocket(sock *addrSocket) {
	for {
		conn, err := sock.tcpLn.AcceptTCP()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return // reconcile removed this address, or the process is shutting down
			}
			logThrottled("tcp_accept_error", "TCP accept error: %v", err)
			time.Sleep(100 * time.Millisecond) // out of file descriptors must not spin
			continue
		}
		info := sock.ifInfo.Load()
		srcIP := conn.RemoteAddr().(*net.TCPAddr).IP
		if info.subnet != nil && !info.subnet.Contains(srcIP) {
			droppedTotal.Add(1)
			conn.Close()
			continue
		}
		if !accessPermits(srcIP, info.name) {
			droppedTotal.Add(1)
			conn.Close()
			continue
		}
		if !isAllowed(srcIP, info.acl.rateLimit, info.acl.rateBurst, info.acl.rateLimitScope) {
			droppedTotal.Add(1)
			rateLimitedTotal.Add(1)
			logThrottled("rate_limit_tcp:"+info.name, "[RATELIMIT] dropped TCP connection from %s on %s: rate limit exceeded (%d/s burst %d, scope=%s)",
				srcIP, info.name, info.acl.rateLimit, info.acl.rateBurst, info.acl.rateLimitScope)
			conn.Close()
			continue
		}
		if !ifaceAllowed(sock.ifIndex, info.acl.interfaceRateLimit, info.acl.interfaceRateBurst) {
			droppedTotal.Add(1)
			rateLimitedTotal.Add(1)
			logThrottled("iface_rate_limit_tcp:"+info.name, "[RATELIMIT] dropped TCP connection on %s: interface aggregate rate limit exceeded (%d/s burst %d)",
				info.name, info.acl.interfaceRateLimit, info.acl.interfaceRateBurst)
			conn.Close()
			continue
		}
		ifaceCounter := tcpConnCounterFor(sock.ifIndex)
		if ifaceCounter.Load() >= int64(info.acl.maxTCPConnections) || tcpConnections.Load() >= maxTCPTotal {
			droppedTotal.Add(1)
			conn.Close()
			continue
		}
		key := srcIP.String()
		tcpConnMu.Lock()
		if tcpConnPerSrc[key] >= info.acl.maxTCPPerSource {
			tcpConnMu.Unlock()
			droppedTotal.Add(1)
			conn.Close()
			continue
		}
		tcpConnPerSrc[key]++
		tcpConnMu.Unlock()
		tcpConnections.Add(1)
		ifaceCounter.Add(1)

		go func(c *net.TCPConn, srcKey string, ifIndex int, acl *resolvedACL, ifaceCounter *atomic.Int64) {
			defer func() {
				c.Close()
				tcpConnMu.Lock()
				tcpConnPerSrc[srcKey]--
				if tcpConnPerSrc[srcKey] == 0 {
					delete(tcpConnPerSrc, srcKey)
				}
				tcpConnMu.Unlock()
				tcpConnections.Add(-1)
				ifaceCounter.Add(-1)
			}()
			defer recoverQuery()
			handleTCPConn(c, ifIndex, acl)
		}(conn, key, sock.ifIndex, info.acl, ifaceCounter)
	}
}

func handleTCPConn(conn *net.TCPConn, ifIndex int, acl *resolvedACL) {
	defer conn.Close()
	opened := time.Now()
	deadline := tcpDeadline(opened, opened)
	conn.SetDeadline(deadline)
	var srcIP net.IP
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		srcIP = a.IP
	}

	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		queryLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if queryLen < 12 || queryLen > conf().MaxPacketSize {
			return
		}
		query := make([]byte, queryLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}

		deadline = tcpDeadline(opened, time.Now())
		conn.SetDeadline(deadline)

		if !paceQuery(srcIP, acl, deadline) {
			return
		}
		queriesTotal.Add(1)

		if !validateDNSQuery(query) {
			droppedTotal.Add(1)
			if resp := queryProblem(query); resp != nil {
				writeTCPResponse(conn, withOPT(resp, query))
			}
			continue
		}
		qname, qtype, qclass, _ := parseQuestion(query)
		rawQName, _ := parseRawQName(query)
		if acl != nil && acl.counters != nil {
			acl.counters.queries.Add(1)
		}
		if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			logQuery("tcp", qname, qtype, ra.IP)
		}

		if aclDenies(acl, qname, qtype) {
			aclDeniedTotal.Add(1)
			writeTCPResponse(conn, makeRefused(query))
			continue
		}
		if resp, ok := haikuReply(query, qname, qtype, qclass); ok {
			localAnsweredTotal.Add(1)
			writeTCPResponse(conn, resp)
			continue
		}

		qnameLower := strings.ToLower(qname)
		decision := matchRewrite(acl, qnameLower, qtype)
		if decision.answer != nil {
			rewriteAnsweredTotal.Add(1)
			qnameEnd, ok := questionEndOffset(query)
			if !ok {
				droppedTotal.Add(1)
				continue
			}
			writeTCPResponse(conn, withOPT(makeSynthesizedAnswer(query, qnameEnd, decision.answer, decision.answerTTL, decision.hasRecord), query))
			continue
		}

		held := false
		if t := localTable.Load(); t != nil && !decision.rewritten {
			resp, st := t.Respond(query, nil, true)
			if st == dnsanswer.Answered {
				localAnsweredTotal.Add(1)
				writeTCPResponse(conn, resp)
				continue
			}
			held = st == dnsanswer.ForwardHeld || isHeldAbove(strings.ToLower(qname))
		}

		forwardQName := qname
		forwardQNameLower := qnameLower
		queryToSend := query
		if decision.rewritten {
			forwardQName = decision.targetLower
			forwardQNameLower = decision.targetLower
			qnameEnd, ok := questionEndOffset(query)
			if !ok {
				droppedTotal.Add(1)
				continue
			}
			built, err := buildRewrittenQuery(query, qnameEnd, forwardQNameLower, qtype, qclass)
			if err != nil {
				droppedTotal.Add(1)
				continue
			}
			queryToSend = built
		}
		rawForwardName := rawQName
		if decision.rewritten {
			encoded, err := encodeName(forwardQNameLower)
			if err != nil {
				droppedTotal.Add(1)
				continue
			}
			rawForwardName = encoded
		}

		opts := readQuery(query)
		if resp, ok := answerHere(query, forwardQNameLower, qtype, held, localReverse()); ok && !decision.rewritten {
			resp = withOPT(resp, query)
			localAnsweredTotal.Add(1)
			writeTCPResponse(conn, forClient(resp, query, opts, false, false))
			continue
		}
		cacheKey := cacheKey{qnameRaw: string(bytes.ToLower(rawForwardName)), qtype: qtype, qclass: qclass, do: opts.do, cd: opts.cd}

		if isCacheableType(qtype) && !opts.noCache {
			if resp, found := cacheGet(cacheKey); found {
				cacheHits.Add(1)
				binary.BigEndian.PutUint16(resp[0:2], binary.BigEndian.Uint16(query[0:2]))
				flags := binary.BigEndian.Uint16(resp[2:4])
				flags &^= 0x0020
				binary.BigEndian.PutUint16(resp[2:4], flags)
				if decision.rewritten {
					translated, err := rewriteResponseNames(resp, forwardQNameLower, qname)
					if err != nil {
						writeTCPResponse(conn, makeServFail(query))
						continue
					}
					resp = translated
					rewriteForwardedTotal.Add(1)
				}
				if held {
					asNoData(resp)
				}
				writeTCPResponse(conn, forClient(resp, query, opts, false, decision.rewritten))
				continue
			}
			cacheMisses.Add(1)
		}
		if rcode, ok := cachedFailure(cacheKey, time.Now()); ok && !opts.noCache && questionIsRecursive(query) {
			writeTCPResponse(conn, errorReply(query, rcode))
			continue
		}

		if !paceForward(srcIP, deadline) {
			return
		}
		if !acquireOutstanding() {
			droppedTotal.Add(1)
			continue
		}

		// Held explicitly, released at every exit point below instead of deferred.
		var resp []byte
		for _, pool := range orderedPools(time.Now(), upstreamsFor(forwardQNameLower)) {
			r, err := forwardTCP(pool.addr, pool.source, queryToSend, conf().TCPTimeout.D())
			if err == nil {
				resp = r
				break
			}
			upstreamErrors.Add(1)
		}

		if resp == nil {
			if !opts.noCache {
				noteOutcome(cacheKey, query, nil)
			}
			servfail := makeServFail(query)
			writeTCPResponse(conn, servfail)
			releaseOutstanding()
			continue
		}

		if !validateDNSResponse(resp, binary.BigEndian.Uint16(query[0:2]), forwardQName, qtype, qclass) {
			droppedTotal.Add(1)
			if !opts.noCache {
				noteOutcome(cacheKey, query, nil)
			}
			servfail := makeServFail(query)
			writeTCPResponse(conn, servfail)
			releaseOutstanding()
			continue
		}

		flags := binary.BigEndian.Uint16(resp[2:4])
		flags &^= 0x0020
		binary.BigEndian.PutUint16(resp[2:4], flags)

		if !opts.noCache {
			noteOutcome(cacheKey, query, resp)
			if stored, ttl, ok := cacheForm(resp, qtype); ok {
				cacheSet(cacheKey, stored, ttl)
			}
		}
		if decision.rewritten {
			translated, err := rewriteResponseNames(resp, forwardQNameLower, qname)
			if err != nil {
				writeTCPResponse(conn, makeServFail(query))
				releaseOutstanding()
				continue
			}
			resp = translated
			rewriteForwardedTotal.Add(1)
		}
		if held {
			asNoData(resp)
		}
		writeTCPResponse(conn, resp)
		forwardedTotal.Add(1)
		releaseOutstanding()
	}
}

// asNoData turns an upstream "no such name" for a name held here into "no data": the name exists (RFC 8020).
func asNoData(resp []byte) {
	if len(resp) >= 12 && resp[3]&0x0f == 3 && resp[6] == 0 && resp[7] == 0 {
		resp[3] &^= 0x0f
		resp[2] |= 0x04 // authoritative, as dnsmasq answered it
	}
}

func writeTCPResponse(conn *net.TCPConn, resp []byte) {
	if len(resp) > 65535 {
		return
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	if err := writeFull(conn, lenBuf[:]); err != nil {
		return
	}
	if err := writeFull(conn, resp); err != nil {
		return
	}
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// ------------------------- Buffer Pool -------------------------

var packetPool = sync.Pool{}

func getPacketBuffer() []byte {
	buf := packetPool.Get()
	if buf == nil {
		return make([]byte, conf().MaxPacketSize)
	}
	return buf.([]byte)
}

func putPacketBuffer(buf []byte) {
	packetPool.Put(buf)
}

// ------------------------- Main -------------------------

var version = "0.9.7-dev"

func main() {
	configPath := flag.String("config", "dnsrelay.json", "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	guardParse("dnshived-dnsrelay")

	if *showVersion {
		fmt.Println("dnshived-dnsrelay", version+labVersionSuffix())
		os.Exit(0)
	}

	guardCheckDaemonUser("dnshived")
	guardHold("/run/dnshived/dnsrelay.lock")
	// Signals are caught from the start: a reload sent while the relay still starts must not end it.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2)

	if err := loadConfig(*configPath); err != nil {
		log.Fatalf("load config: %v", err)
	}

	if conf().LogFile != "" {
		f, err := os.OpenFile(conf().LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Fatalf("open log: %v", err)
		}
		defer f.Close()
		logger = log.New(f, "", log.LstdFlags)
	} else {
		logger = log.New(os.Stdout, "", log.LstdFlags)
	}

	// init rate shards
	for i := range rateShards {
		rateShards[i] = newRateShard()
	}
	tcpConnPerSrc = make(map[string]int)
	initCacheShards()
	applyAccess(*conf())

	// register allowed interfaces
	initialIfaces := make(map[int]*ifaceInfo, len(conf().AllowedInterfaces))
	startSnap, err := netsnap.Take()
	if err != nil {
		logger.Fatalf("read the interfaces: %v", err)
	}
	for _, name := range conf().AllowedInterfaces {
		idx, info, err := buildIfaceInfo(name, startSnap)
		if err != nil {
			logger.Fatalf("%v", err)
		}
		initialIfaces[idx] = info
	}
	allowedIfaces.Store(&initialIfaces)

	// create shutdown context
	shutdownCtx, shutdownCancel = context.WithCancel(context.Background())
	defer shutdownCancel()

	setLocalReverse(conf())
	if err := applyUpstreams(shutdownCtx, conf()); err != nil {
		logger.Fatalf("failed to create the upstream pools: %v", err)
	}

	labStart(func() string {
		if d := os.Getenv("STATE_DIRECTORY"); d != "" {
			return d
		}
		return os.TempDir()
	})

	numWorkers := runtime.GOMAXPROCS(0) * 8
	jobs = make(chan udpJob, 1024)
	var wg sync.WaitGroup
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go udpWorker(&wg, jobs)
	}

	reconcileAddrSockets()
	addrRefreshInterval := conf().AddrRefreshInterval.D()
	go addrSocketReconcileLoop(shutdownCtx)
	go statsFileLoop(shutdownCtx, 15*time.Second)
	setTablePath(conf().TableFile)
	setFeedSocket(shutdownCtx, conf().FeedSocket)
	go tableLoop(shutdownCtx)
	go accessRep.Run(shutdownCtx, accessReportPath, 10*time.Second, accessEnforcing, logger.Printf)

	logger.Printf("dnsrelay started: listen_port=%s upstreams=%v allowed_ifaces=%v cache_size=%d cache_max_bytes=%d max_outstanding=%d rate_scope=%s socket_pool=%d addr_refresh=%s cluster_rewrites=%d",
		conf().ListenAddr, conf().Upstreams, conf().AllowedInterfaces, conf().CacheSize, conf().CacheMaxBytes, conf().MaxOutstanding, conf().RateLimitScope, conf().UpstreamSocketPoolSize, addrRefreshInterval, len(conf().Rewrites))

	for s := range sig {
		switch s {
		case syscall.SIGHUP:
			reloadConfig(*configPath)
			continue
		case syscall.SIGUSR1:
			entries, hits, misses, bytesUsed := cacheStats()
			total := hits + misses
			hitRate := 0.0
			if total > 0 {
				hitRate = float64(hits) / float64(total) * 100
			}
			if conf().CacheMaxBytes > 0 {
				logger.Printf("[CACHE] entries=%d/%d bytes=%d/%d hits=%d misses=%d hit_rate=%.1f%%", entries, conf().CacheSize, bytesUsed, conf().CacheMaxBytes, hits, misses, hitRate)
			} else {
				logger.Printf("[CACHE] entries=%d/%d bytes=%d hits=%d misses=%d hit_rate=%.1f%%", entries, conf().CacheSize, bytesUsed, hits, misses, hitRate)
			}
			continue
		case syscall.SIGUSR2:
			cleared := cacheFlushAll()
			logger.Printf("[CACHE] flushed %d entries", cleared)
			writeStatsFile() // don't leave the stats file showing pre-flush numbers for up to 15s
			continue
		}
		break
	}
	logger.Println("shutting down...")
	shutdownCancel()
	reconcileMu.Lock()
	for _, sock := range openSockets {
		closeAddrSocket(sock)
	}
	reconcileMu.Unlock()
	udpReaderWG.Wait()
	close(jobs)
	wg.Wait()
	forwardWG.Wait()
	logger.Printf("shutdown complete: queries=%d forwarded=%d dropped=%d rate_limited=%d acl_denied=%d rewrite_answered=%d rewrite_forwarded=%d cache_hits=%d cache_misses=%d replies=%d",
		queriesTotal.Load(), forwardedTotal.Load(), droppedTotal.Load(), rateLimitedTotal.Load(), aclDeniedTotal.Load(), rewriteAnsweredTotal.Load(), rewriteForwardedTotal.Load(), cacheHits.Load(), cacheMisses.Load(), repliesSent.Load())
}

// ------------------------- Config Loading -------------------------

func loadConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	c, err := parseConfig(data)
	if err != nil {
		return err
	}
	cfgPtr.Store(c)
	return nil
}

// parseConfig decodes a configuration and fills in the defaults; the result is complete and not changed afterwards.
// Per client address; one VLAN's clients must not share a single bucket.
const (
	defaultRateLimit      = 1000
	defaultRateLimitScope = "host"

	defaultForwardRateLimit = 100
)

func parseConfig(data []byte) (*Config, error) {
	c := new(Config)
	if err := json.Unmarshal(data, c); err != nil {
		return nil, err
	}
	if c.ListenAddr == "" {
		c.ListenAddr = "0.0.0.0:53"
	}
	if c.RateLimit <= 0 {
		c.RateLimit = defaultRateLimit
	}
	if c.RateBurst <= 0 {
		c.RateBurst = c.RateLimit * 2
	}
	c.ifaceRateDefault = c.InterfaceRateLimit <= 0
	if c.ifaceRateDefault {
		c.InterfaceRateLimit = c.RateLimit * 10
	}
	if c.InterfaceRateBurst <= 0 {
		c.InterfaceRateBurst = c.InterfaceRateLimit * 2
	}
	if c.RateLimitScope == "" {
		c.RateLimitScope = defaultRateLimitScope
	}
	if c.RateLimitScope != "subnet" && c.RateLimitScope != "host" {
		return nil, fmt.Errorf("invalid rate_limit_scope: %q", c.RateLimitScope)
	}
	if c.ForwardRateLimit == 0 {
		c.ForwardRateLimit = defaultForwardRateLimit
	}
	if c.ForwardRateBurst <= 0 {
		c.ForwardRateBurst = c.ForwardRateLimit * 5
	}
	if c.UpstreamSocketPoolSize <= 0 {
		c.UpstreamSocketPoolSize = 16
	}
	if c.CacheSize <= 0 {
		c.CacheSize = 5000
	}
	if c.MaxOutstanding <= 0 {
		c.MaxOutstanding = 10000
	}
	if c.MaxTCPConnections <= 0 {
		c.MaxTCPConnections = 1000
	}
	if c.MaxTCPPerSource <= 0 {
		c.MaxTCPPerSource = 10
	}
	if c.Timeout.D() <= 0 {
		c.Timeout = Duration(2 * time.Second)
	}
	if c.TCPTimeout.D() <= 0 {
		c.TCPTimeout = Duration(5 * time.Second)
	}
	if c.MaxPacketSize <= 0 {
		c.MaxPacketSize = 4096
	}
	if c.MaxPacketSize > 65535 {
		c.MaxPacketSize = 65535
	}
	if c.AddrRefreshInterval.D() <= 0 {
		c.AddrRefreshInterval = Duration(2 * time.Second)
	}
	// An empty list is allowed and means: answer what is held here, forward nothing. A missing one is a broken file.
	if c.Upstreams == nil {
		return nil, fmt.Errorf("no upstreams in the configuration")
	}
	if _, err := parseUpstreams(c.Upstreams); err != nil {
		return nil, err
	}
	return c, nil
}

func ipToUint32(ip net.IP) uint32 {
	return binary.BigEndian.Uint32(ip.To4())
}

var (
	localTable         atomic.Pointer[dnsanswer.Table]
	localAnsweredTotal atomic.Uint64
	tablePath          atomic.Pointer[string]
)

const maxTableFile = 128 << 20

func setTablePath(p string) { tablePath.Store(&p) }

// tableLoop loads the answer table the daemon publishes and swaps it in when the file changes. A damaged or
// unreadable file is reported once and the table in use stays; clearing the path drops the table.
func tableLoop(ctx context.Context) {
	var lastPath string
	var lastMod time.Time
	var lastSize int64
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if feedActive() {
			continue
		}
		var path string
		if p := tablePath.Load(); p != nil {
			path = *p
		}
		if path == "" {
			if lastPath != "" {
				localTable.Store(nil)
				heldAbove.Store(nil)
				logger.Printf("[INFO] table dropped: no table_file configured any more")
				lastPath = ""
			}
			continue
		}
		st, err := os.Stat(path)
		if err != nil || path == lastPath && st.ModTime().Equal(lastMod) && st.Size() == lastSize {
			continue
		}
		lastPath, lastMod, lastSize = path, st.ModTime(), st.Size()
		if st.Size() > maxTableFile {
			logger.Printf("[ERROR] table %s is %d bytes, over the %d limit", path, st.Size(), maxTableFile)
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			logger.Printf("[ERROR] table %s: %v", path, err)
			continue
		}
		t, spec, err := dnsanswer.DecodeTable(b)
		if err != nil {
			logger.Printf("[ERROR] table %s: %v (keeping the table in use)", path, err)
			continue
		}
		heldAbove.Store(namesAbove(spec))
		localTable.Store(t)
		logger.Printf("[INFO] table loaded: %d names, %d records, serial %d", t.Names(), t.Records(), spec.Serial)
	}
}
