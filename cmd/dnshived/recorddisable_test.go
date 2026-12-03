// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/activation"
	"dnshived/internal/config"
)

func TestCheckDisabledRecords(t *testing.T) {
	old := dnsDisableGuard
	defer func() { dnsDisableGuard = old }()
	dnsDisableGuard = func() activation.Result {
		return activation.Result{Blocking: []activation.Blocker{{Name: "core-2", Reason: "older"}}}
	}
	domain := func(off bool) *config.Cluster {
		return &config.Cluster{LocalDomains: []config.LocalDomain{{Name: "demo.lan", Records: []config.LocalDomainHost{{Host: "a", Type: "A", Value: "10.0.0.1", Disabled: off}}}}}
	}
	if err := checkDisabledRecords(domain(false), domain(true)); err == nil {
		t.Error("disabling with an older core must be refused")
	}
	if err := checkDisabledRecords(domain(true), domain(true)); err != nil {
		t.Errorf("an already disabled record is not checked again: %v", err)
	}
	if err := checkDisabledRecords(domain(true), domain(false)); err != nil {
		t.Errorf("enabling is always allowed: %v", err)
	}
}
