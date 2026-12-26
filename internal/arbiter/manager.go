// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

// Package arbiter implements the witness protocol for scope ownership.
package arbiter

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"dnshived/internal/loglevel"
	"dnshived/internal/psksign"
	"dnshived/internal/timehealth"
	"dnshived/internal/trustedhosts"
)

const (
	tokenTTL        = 15 * time.Second
	cleanupInterval = 2 * time.Second
	// timestampWindow is how far a request's timestamp may differ from this core's clock. It is wide so that
	// clocks that drift apart do not stop the grants; replays are refused by the nonce cache, which keeps a nonce
	// for as long as its timestamp can be accepted from either side.
	timestampWindow = 60 // seconds
	nonceMaxAge     = 2*timestampWindow + 5
)

// clockHealthy is only reported: a clock error must not stop the grants. A variable for the tests.
var clockHealthy = func() bool { return timehealth.IsHealthyStrict(5 * time.Second) }

// Manager tracks granted scope tokens and serves the token API.
type Manager struct {
	mu           sync.Mutex
	tokens       map[string]*Token // scope → active token
	dropped      map[grantKey]time.Time
	psk          []byte
	nodeID       string
	quorumFunc   func() bool
	nonceCache   map[string]int64 // nonce → timestamp (replay protection)
	startOnce    sync.Once
	trustedHosts trustedhosts.Set

	// dataDir/dirty back Manager's own persistence.
	dataDir string
	dirty   bool

	// grantsPausedUntil: grants are flushed to disk asynchronously, so after a restart this
	// arbiter may have forgotten a grant that is still valid; it grants nothing new until that has expired.
	grantsPausedUntil time.Time
	started           int64 // unix seconds

	clockBad atomic.Bool
	onDrop   func()
	// leaseWait reports whether this core's relay holds the DHCP leases up to a revision; it may block until ctx ends.
	leaseWait func(ctx context.Context, rev uint64) bool
}

type grantKey struct {
	scope, owner string
	incarnation  uint64
}

// New creates a Manager.
func New(psk []byte, quorumFunc func() bool, dataDir string) *Manager {
	return &Manager{
		tokens:     loadTokens(dataDir),
		dropped:    make(map[grantKey]time.Time),
		psk:        psk,
		quorumFunc: quorumFunc,
		nonceCache: make(map[string]int64),
		dataDir:    dataDir,

		grantsPausedUntil: time.Now().Add(tokenTTL),
		started:           time.Now().Unix(),
	}
}

// StopPersisting stops every later write of the grants to disk. Used before a node wipes its data.
func (m *Manager) StopPersisting() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dataDir = ""
	m.dirty = false
}

// GrantedScopes returns the scopes with an unexpired grant.
func (m *Manager) GrantedScopes() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]bool, len(m.tokens))
	for scope, tok := range m.tokens {
		if !tok.Expired() {
			out[scope] = true
		}
	}
	return out
}

// ReleaseOwner drops every grant held by nodeID and returns the released scopes, sorted. Only the holder itself may
// ask for this, after it has stopped serving: a grant dropped while its holder still serves allows two servers.
func (m *Manager) ReleaseOwner(nodeID string) []string {
	if nodeID == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var released []string
	for scope, t := range m.tokens {
		if t.Owner == nodeID {
			m.dropped[grantKey{scope, t.Owner, t.Incarnation}] = time.Now().Add(tokenTTL)
			delete(m.tokens, scope)
			released = append(released, scope)
		}
	}
	if len(released) > 0 {
		m.dirty = true
	}
	sort.Strings(released)
	return released
}

// ResumeGrants ends the startup pause early.
func (m *Manager) ResumeGrants() {
	m.mu.Lock()
	m.grantsPausedUntil = time.Time{}
	m.mu.Unlock()
}

// SetOnDrop sets what runs after a holder released at least one grant. Call before AddRoutes.
func (m *Manager) SetOnDrop(fn func()) {
	m.onDrop = fn
}

// SetLeaseWait sets the check a release waits for. Call before AddRoutes.
func (m *Manager) SetLeaseWait(fn func(ctx context.Context, rev uint64) bool) {
	m.leaseWait = fn
}

// SetNodeID sets the arbiter's own node ID, signed into every token it issues or renews.
func (m *Manager) SetNodeID(id string) {
	m.nodeID = id
}

func (m *Manager) SetTrustedHosts(hosts []string) {
	m.trustedHosts = trustedhosts.New(hosts)
}

// checkTrustedHost denies a request from a source address not in the
// configured allowlist, writing the response itself on denial.
func (m *Manager) checkTrustedHost(w http.ResponseWriter, r *http.Request) bool {
	if m.trustedHosts.Allowed(r.RemoteAddr) {
		return true
	}
	loglevel.Warnf("[ARBITER:DENY_UNTRUSTED] request from untrusted host: remote_addr=%s path=%s", r.RemoteAddr, r.URL.Path)
	http.Error(w, "source address not in trusted_hosts", http.StatusForbidden)
	return false
}

// AddRoutes registers the token API endpoints on the given mux.
func (m *Manager) AddRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/token/request", m.handleRequest)
	mux.HandleFunc("/api/v1/token/renew", m.handleRenew)
	mux.HandleFunc("POST /api/v1/token/renew-batch", m.handleRenewBatch)
	mux.HandleFunc("/api/v1/token/status", m.handleStatus)
	mux.HandleFunc("POST /api/v1/token/drop", m.handleDrop)
	m.startOnce.Do(func() { go m.cleanupLoop() })
	loglevel.Infof("[ARBITER:INIT] token endpoints registered")
}

func (m *Manager) cleanupLoop() {
	ticker := time.NewTicker(cleanupInterval)
	for range ticker.C {
		m.mu.Lock()
		now := time.Now()
		for scope, tok := range m.tokens {
			if now.After(tok.ExpiresAt) {
				delete(m.tokens, scope)
				m.dirty = true
				loglevel.Warnf("[ARBITER:EXPIRE] token expired: scope=%s owner=%s", scope, tok.Owner)
			}
		}
		for key, until := range m.dropped {
			if now.After(until) {
				delete(m.dropped, key)
			}
		}
		cutoff := now.Unix() - nonceMaxAge
		for nonce, ts := range m.nonceCache {
			if ts < cutoff {
				delete(m.nonceCache, nonce)
			}
		}

		// Debounced persistence flush.
		var snapshot map[string]*Token
		dir := m.dataDir
		if m.dirty && dir != "" {
			snapshot = make(map[string]*Token, len(m.tokens))
			for scope, tok := range m.tokens {
				cp := *tok
				snapshot[scope] = &cp
			}
			m.dirty = false
		}
		m.mu.Unlock()

		if snapshot != nil {
			if err := saveTokens(dir, snapshot); err != nil {
				loglevel.Warnf("[ARBITER:WARN] persist tokens: %v", err)
			}
		}
	}
}

// noteClock logs when this core's clock turns unhealthy or healthy again. It never refuses a grant.
func (m *Manager) noteClock() {
	bad := !clockHealthy()
	if m.clockBad.Swap(bad) == bad {
		return
	}
	if bad {
		loglevel.Warnf("[ARBITER:CLOCK] this core's clock is not synchronised or is more than 5 s off; grants continue, check the time service")
		return
	}
	loglevel.Infof("[ARBITER:CLOCK] this core's clock is synchronised again")
}

// inWindow refuses a request whose timestamp is further than timestampWindow from this core's clock.
func (m *Manager) inWindow(w http.ResponseWriter, now, ts int64, node string) bool {
	if why := m.outOfWindow(now, ts, node); why != "" {
		http.Error(w, why, http.StatusBadRequest)
		return false
	}
	return true
}

func (m *Manager) outOfWindow(now, ts int64, node string) string {
	if abs64(now-ts) <= timestampWindow {
		return ""
	}
	loglevel.Warnf("[ARBITER:CLOCK] request from %s refused: its clock differs from this core's by %d s (limit %d s), check the time service on both",
		node, now-ts, timestampWindow)
	return "timestamp out of window"
}

// signedBeforeStart: the nonce cache is empty after a restart, so a request signed before it could be replayed while
// its timestamp is still in the window.
func signedBeforeStart(now, ts, started int64) bool {
	return now-started < nonceMaxAge && ts < started
}

func (m *Manager) freshSinceStart(w http.ResponseWriter, now, ts int64, node string) bool {
	if why := m.replayable(now, ts, node); why != "" {
		http.Error(w, why, http.StatusBadRequest)
		return false
	}
	return true
}

func (m *Manager) replayable(now, ts int64, node string) string {
	if !signedBeforeStart(now, ts, m.started) {
		return ""
	}
	loglevel.Warnf("[ARBITER:REPLAY] request from %s refused: signed %d s before this core started", node, m.started-ts)
	return "signed before restart"
}

// outOfTime is why a request signed at ts cannot be taken now, "" when it can.
func (m *Manager) outOfTime(now, ts int64, node string) string {
	if why := m.outOfWindow(now, ts, node); why != "" {
		return why
	}
	return m.replayable(now, ts, node)
}

// MaxRenewBatch is the most renewals one request may carry.
const MaxRenewBatch = 1024

// maxTokenBytes bounds a request or renewal of one token, both of which are read before they are authenticated.
const maxTokenBytes = 64 << 10

// handleRequest handles POST /api/v1/token/request — a worker asks to
// own a scope.
func (m *Manager) handleRequest(w http.ResponseWriter, r *http.Request) {
	if !m.checkTrustedHost(w, r) {
		return
	}
	m.noteClock()
	if !m.quorumFunc() {
		http.Error(w, "no quorum", http.StatusServiceUnavailable)
		return
	}

	var req struct {
		Scope       string `json:"scope"`
		NodeID      string `json:"node_id"`
		Incarnation uint64 `json:"incarnation"`
		Timestamp   int64  `json:"timestamp"`
		Nonce       string `json:"nonce"`
		HMAC        string `json:"hmac"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTokenBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	// Verify HMAC.
	data := fmt.Sprintf("%s:%s:%d:%d:%s", req.Scope, req.NodeID, req.Incarnation, req.Timestamp, req.Nonce)
	if !m.verifyHMAC(data, req.HMAC) {
		http.Error(w, "HMAC invalid", http.StatusUnauthorized)
		return
	}

	now := time.Now().Unix()
	if !m.inWindow(w, now, req.Timestamp, req.NodeID) || !m.freshSinceStart(w, now, req.Timestamp, req.NodeID) {
		return
	}

	// Nonce replay check.
	m.mu.Lock()
	if _, ok := m.nonceCache[req.Nonce]; ok {
		m.mu.Unlock()
		http.Error(w, "nonce reused", http.StatusBadRequest)
		return
	}
	m.nonceCache[req.Nonce] = now

	// Grant or deny.
	existing, occupied := m.tokens[req.Scope]
	if occupied && !existing.Expired() && existing.Owner != req.NodeID {
		m.mu.Unlock()
		loglevel.Warnf("[ARBITER:DENY] token request denied: scope=%s requester=%s held_by=%s",
			req.Scope, req.NodeID, existing.Owner)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"accepted": false,
			"reason":   "scope already owned by " + existing.Owner,
		})
		return
	}
	if wait := time.Until(m.grantsPausedUntil); wait > 0 && !(occupied && !existing.Expired() && existing.Owner == req.NodeID) {
		m.mu.Unlock()
		loglevel.InfoOnChange("arbiter-pause:"+req.Scope, "paused", "[ARBITER:PAUSE] token request deferred after arbiter start: scope=%s requester=%s, new grants resume in %s",
			req.Scope, req.NodeID, wait.Round(time.Second))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"accepted": false,
			"reason":   fmt.Sprintf("arbiter restarted, new grants resume in %s", wait.Round(time.Second)),
		})
		return
	}

	tok := &Token{
		Scope:       req.Scope,
		Owner:       req.NodeID,
		Incarnation: req.Incarnation,
		GrantedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(tokenTTL),
		Nonce:       randomHex(16),
		Arbiter:     m.nodeID,
	}
	tok.Signature = tok.Sign(m.psk)
	m.tokens[req.Scope] = tok
	if !occupied || existing.Owner != tok.Owner || existing.Incarnation != tok.Incarnation {
		m.dirty = true
	}
	granted := *tok
	m.mu.Unlock()

	loglevel.Infof("[ARBITER:GRANT] token granted: scope=%s owner=%s", req.Scope, req.NodeID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"accepted": true,
		"token":    granted,
	})
}

type renewal struct {
	Token     Token  `json:"token"`
	Nonce     string `json:"nonce"`
	Timestamp int64  `json:"timestamp"`
}

// handleRenew handles POST /api/v1/token/renew — a worker extends its
// token.
func (m *Manager) handleRenew(w http.ResponseWriter, r *http.Request) {
	if !m.mayRenew(w, r) {
		return
	}
	var req renewal
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTokenBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	renewed, status, why := m.renew(req)
	if status != http.StatusOK {
		http.Error(w, why, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"accepted": true,
		"token":    renewed,
	})
}

// handleRenewBatch handles POST /api/v1/token/renew-batch: many renewals in one request. Each is checked as a single
// one is, and a refusal leaves the others alone. The answers are in the order of the request.
func (m *Manager) handleRenewBatch(w http.ResponseWriter, r *http.Request) {
	if !m.mayRenew(w, r) {
		return
	}
	var req struct {
		Items []renewal `json:"items"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDropBytes)).Decode(&req); err != nil || len(req.Items) > MaxRenewBatch {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	type answer struct {
		Accepted bool   `json:"accepted"`
		Token    *Token `json:"token,omitempty"`
	}
	answers := make([]answer, len(req.Items))
	for i, item := range req.Items {
		if renewed, status, _ := m.renew(item); status == http.StatusOK {
			answers[i] = answer{true, &renewed}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"results": answers})
}

func (m *Manager) mayRenew(w http.ResponseWriter, r *http.Request) bool {
	if !m.checkTrustedHost(w, r) {
		return false
	}
	m.noteClock()
	if !m.quorumFunc() {
		http.Error(w, "no quorum", http.StatusServiceUnavailable)
		return false
	}
	return true
}

// renew extends one token; on a refusal it returns the HTTP status and the reason.
func (m *Manager) renew(req renewal) (Token, int, string) {
	// Verify the token's own cryptographic signature.
	if !req.Token.Verify(m.psk) {
		return Token{}, http.StatusUnauthorized, "invalid token signature"
	}

	now := time.Now().Unix()
	if why := m.outOfTime(now, req.Timestamp, req.Token.Owner); why != "" {
		return Token{}, http.StatusBadRequest, why
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nonceCache[req.Nonce]; ok {
		return Token{}, http.StatusBadRequest, "nonce reused"
	}
	m.nonceCache[req.Nonce] = now

	existing, ok := m.tokens[req.Token.Scope]
	if !ok {
		// Until a dropped grant would have expired, its tokens are still valid and must not bring it back.
		until, wasDropped := m.dropped[grantKey{req.Token.Scope, req.Token.Owner, req.Token.Incarnation}]
		if req.Token.Expired() || (wasDropped && !time.Now().After(until)) {
			return Token{}, http.StatusNotFound, "token not found or mismatched"
		}
		cp := req.Token
		m.tokens[req.Token.Scope] = &cp
		existing = &cp
		m.dirty = true
		loglevel.Infof("[ARBITER:REHEAL] accepted still-valid token with no prior memory: scope=%s owner=%s", req.Token.Scope, req.Token.Owner)
	} else if existing.Owner != req.Token.Owner || existing.Incarnation != req.Token.Incarnation {
		return Token{}, http.StatusNotFound, "token not found or mismatched"
	}

	// Extend the token.
	existing.ExpiresAt = time.Now().Add(tokenTTL)
	existing.Nonce = randomHex(16)
	existing.Arbiter = m.nodeID
	existing.Signature = existing.Sign(m.psk)
	return *existing, http.StatusOK, ""
}

// leaseWaitMax stays below the sender's request timeout.
const leaseWaitMax = 2 * time.Second

// maxDropBytes bounds a release request (about 500 bytes per scope).
const maxDropBytes = 8 << 20

// handleDrop handles POST /api/v1/token/drop: a holder that stopped serving gives back the grants it presents. Only
// the exact grant is removed, so one renewed or granted to another node since then stays.
func (m *Manager) handleDrop(w http.ResponseWriter, r *http.Request) {
	if !m.checkTrustedHost(w, r) {
		return
	}
	var req struct {
		Tokens    []Token `json:"tokens"`
		LeaseRev  *uint64 `json:"lease_rev"`
		CheckOnly bool    `json:"check_only"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDropBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	// Verified first: the route needs no API token, so the held signature is compared only with authentic ones.
	tokens := req.Tokens[:0]
	for _, t := range req.Tokens {
		if !t.Expired() && t.Verify(m.psk) {
			tokens = append(tokens, t)
		}
	}
	if len(tokens) > 0 {
		if req.LeaseRev == nil {
			http.Error(w, "the holder did not wait for its leases", http.StatusConflict)
			return
		}
		if m.leaseWait != nil {
			ctx, cancel := context.WithTimeout(r.Context(), leaseWaitMax)
			ok := m.leaseWait(ctx, *req.LeaseRev)
			cancel()
			if !ok {
				http.Error(w, "leases not here yet", http.StatusConflict)
				return
			}
		}
	}
	if req.CheckOnly {
		tokens = nil
	}
	released := 0
	m.mu.Lock()
	for _, t := range tokens {
		held, ok := m.tokens[t.Scope]
		if !ok || held.Owner != t.Owner || held.Signature != t.Signature {
			continue
		}
		m.dropped[grantKey{held.Scope, held.Owner, held.Incarnation}] = held.ExpiresAt
		delete(m.tokens, t.Scope)
		m.dirty = true
		released++
	}
	m.mu.Unlock()
	if released > 0 {
		loglevel.Debugf("[ARBITER:DROP] %d grant(s) released by their holder", released)
		if m.onDrop != nil {
			m.onDrop()
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"released": released})
}

// handleStatus serves GET /api/v1/token/status — visibility into active
// tokens.
func (m *Manager) handleStatus(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]interface{})
	for scope, tok := range m.tokens {
		out[scope] = map[string]interface{}{
			"owner":      tok.Owner,
			"expires_at": tok.ExpiresAt,
			"expired":    tok.Expired(),
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (m *Manager) verifyHMAC(data, received string) bool {
	return psksign.Verify(m.psk, data, received)
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// randomHex returns n random bytes hex-encoded (2n characters).
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("[ARBITER] crypto/rand failed, refusing to issue a predictable nonce: %v", err)
	}
	return hex.EncodeToString(b)
}
