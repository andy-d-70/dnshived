// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"net/http"

	"dnshived/internal/cluster"
	"dnshived/internal/trustedhosts"
)

// peerAllow is the trusted-host check of the peer routes (journal, stores, audit replication). It asks the observer,
// whose list follows every membership change; only without an observer (tests) the list given at start applies.
func peerAllow(observer *cluster.Observer, trusted []string) func(*http.Request) bool {
	if observer == nil {
		set := trustedhosts.New(trusted)
		return func(r *http.Request) bool { return set.Allowed(r.RemoteAddr) }
	}
	return func(r *http.Request) bool { return observer.AllowsHost(r.RemoteAddr) }
}
