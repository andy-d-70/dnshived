// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"dnshived/internal/config"
)

func TestPingAddresses_OnlyTheScopesOwnNetwork(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	ping := func(_ context.Context, ip [4]byte) (bool, error) {
		calls.Add(1)
		switch ip[3] {
		case 2:
			return true, nil
		case 3:
			return false, errors.New("not permitted")
		}
		return false, nil
	}
	got := pingAddresses(context.Background(), config.ScopeConfig{VIP: "10.0.0.1/24"},
		[]string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.1.2", "8.8.8.8", "10.0.0.0", "::1", "nonsense"}, ping)
	want := map[string]string{"10.0.0.2": pingAnswers, "10.0.0.3": "could not ping: not permitted", "10.0.0.4": pingNoAnswer}
	for _, outside := range []string{"10.0.1.2", "8.8.8.8", "10.0.0.0", "::1", "nonsense"} {
		want[outside] = "not an address of this scope"
	}
	for ip, w := range want {
		if got[ip] != w {
			t.Errorf("%s = %q, want %q", ip, got[ip], w)
		}
	}
	if calls.Load() != 3 {
		t.Errorf("%d pings sent, want 3", calls.Load())
	}
}
