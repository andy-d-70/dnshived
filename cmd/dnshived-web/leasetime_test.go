// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import "testing"

func TestLeaseTimeFromForm(t *testing.T) {
	for in, want := range map[string]string{"": "", " 12H ": "12h", "7d": "7d", "3600": "3600", "2m": "2m", "infinite": "infinite"} {
		if got, err := leaseTimeFromForm(in); err != nil || got != want {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "30s", "1m", "2w", "12 h", "h", "-5m", "forever", "1h30m"} {
		if got, err := leaseTimeFromForm(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestWizardBuildScopeKeepsLeaseTime(t *testing.T) {
	sc, _, err := wizardBuildScope(wizardData{LeaseTime: "2h"})
	if err != nil || sc.DHCPLeaseTime != "2h" {
		t.Fatalf("lease %q, %v", sc.DHCPLeaseTime, err)
	}
}
