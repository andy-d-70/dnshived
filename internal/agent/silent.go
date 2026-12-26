// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"sync"
	"time"
)

// silentFor is how long an arbiter that did not answer is not asked again. Waiting for a dead core once per scope
// made a round over many scopes outlast the permissions it renews.
const silentFor = 4 * time.Second

type silentArbiters struct {
	mu    sync.Mutex
	until map[string]time.Time
}

// skip reports whether addr is not to be asked now. Once the time is up, one caller asks while the others still skip.
func (s *silentArbiters) skip(addr string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.until[addr]
	if !ok {
		return false
	}
	if now.Before(until) {
		return true
	}
	s.until[addr] = now.Add(silentFor)
	return false
}

func (s *silentArbiters) failed(addr string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = make(map[string]time.Time)
	}
	s.until[addr] = now.Add(silentFor)
}

func (s *silentArbiters) answered(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.until, addr)
}
