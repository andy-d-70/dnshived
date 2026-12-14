// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/activation"
	"dnshived/internal/config"
)

// Switching the protection on waits for every core; keeping it on or switching it off never does.
func TestDNSRebindWaitsForEveryCore(t *testing.T) {
	old := dnsRebindGuard
	t.Cleanup(func() { dnsRebindGuard = old })
	dnsRebindGuard = func() activation.Result {
		return activation.Result{Blocking: []activation.Blocker{{Name: "core-2", Reason: "older"}}}
	}
	off, on := &config.Cluster{}, &config.Cluster{DNSRebindProtection: true}
	if checkDNSRebind(off, on) == nil {
		t.Error("switched on with an older core")
	}
	if err := checkDNSRebind(on, on); err != nil {
		t.Error(err)
	}
	if err := checkDNSRebind(on, off); err != nil {
		t.Error(err)
	}
}
