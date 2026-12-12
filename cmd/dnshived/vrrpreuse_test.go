// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"

	"dnshived/internal/activation"
	"dnshived/internal/config"
)

func TestCheckVRRPReuse_NewReuseNeedsEveryCore(t *testing.T) {
	calls := 0
	active := false
	old := vrrpReuseGuard
	t.Cleanup(func() { vrrpReuseGuard = old })
	vrrpReuseGuard = func() activation.Result {
		calls++
		if active {
			return activation.Result{Active: true}
		}
		return activation.Result{Blocking: []activation.Blocker{{Name: "core-3", Reason: "runs 0.9.8.10"}}}
	}
	live := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {VLANID: 100, VRRPID: 5}}}
	reuse := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {VLANID: 100, VRRPID: 5}, "b": {VLANID: 101, VRRPID: 5}}}
	plain := &config.Cluster{Scopes: map[string]config.ScopeConfig{"a": {VLANID: 100, VRRPID: 5}, "b": {VLANID: 101, VRRPID: 6}}}

	if err := checkVRRPReuse(live, plain); err != nil || calls != 0 {
		t.Fatalf("no reuse: err=%v calls=%d, want nil without asking the cores", err, calls)
	}
	err := checkVRRPReuse(live, reuse)
	if err == nil || !strings.Contains(err.Error(), "core-3 (runs 0.9.8.10)") || !strings.Contains(err.Error(), "vrrp_id 5: a, b") {
		t.Fatalf("err = %v, want a refusal naming the reuse and the blocking core", err)
	}
	if err := checkVRRPReuse(reuse, reuse); err != nil {
		t.Errorf("a reuse live already has must not be checked again: %v", err)
	}
	active = true
	if err := checkVRRPReuse(live, reuse); err != nil {
		t.Errorf("every core new enough: err = %v", err)
	}
}
