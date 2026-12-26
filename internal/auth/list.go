// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package auth

import (
	"crypto/subtle"
	"net/http"

	"dnshived/internal/config"
)

// List is what the cluster agreed about tokens beyond this core's own file, so that a core which was away when they
// changed follows without ever receiving a value. Both maps are keyed by Hash of the token.
type List struct {
	// Added are accepted although the file may lack them, with the name, role and expiry given here.
	Added map[string]config.APIToken
	// Revoked are refused although the file may still hold them.
	Revoked map[string]bool
	Hash    func(token string) string
}

type peerLogin struct {
	token string
	allow func(*http.Request) bool
}

// SetList replaces the cluster's list; nil removes it.
func (m *Middleware) SetList(l *List) {
	if l == nil || l.Hash == nil {
		m.list.Store(nil)
		return
	}
	added := make(map[string]resolvedToken, len(l.Added))
	for hash, t := range l.Added {
		added[hash] = resolve(t)
	}
	m.list.Store(&resolvedList{added: added, revoked: l.Revoked, hash: l.Hash})
}

// SetPeer lets another core read with token, derived from the cluster key, from the addresses allow accepts: a core
// whose own API tokens were all replaced while it was away can still ask the others.
func (m *Middleware) SetPeer(token string, allow func(*http.Request) bool) {
	m.peer.Store(&peerLogin{token: token, allow: allow})
}

type resolvedList struct {
	added   map[string]resolvedToken
	revoked map[string]bool
	hash    func(string) string
}

// lookup finds the token a request presented. The cluster's list goes before the file.
func (m *Middleware) lookup(r *http.Request, bearer string) (resolvedToken, bool) {
	if l := m.list.Load(); l != nil {
		hash := l.hash(bearer)
		if l.revoked[hash] {
			return resolvedToken{}, false
		}
		if t, ok := l.added[hash]; ok {
			return t, true
		}
	}
	if t, ok := (*m.tokens.Load())[bearer]; ok {
		return t, true
	}
	p := m.peer.Load()
	if p != nil && p.token != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(p.token)) == 1 && p.allow(r) {
		return resolvedToken{APIToken: config.APIToken{Name: "cluster", Role: "readonly"}}, true
	}
	return resolvedToken{}, false
}
