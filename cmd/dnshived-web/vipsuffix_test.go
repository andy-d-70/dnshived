// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
)

func TestScopeVIPSuffixFollowsTheManagementVIP(t *testing.T) {
	mgmt := &config.MgmtVIPConfig{VIP: "192.0.2.250/24"}
	for name, tc := range map[string]struct {
		c    config.Cluster
		want string
	}{
		"nothing set":     {config.Cluster{}, ""},
		"follows mgmt":    {config.Cluster{MgmtVIP: mgmt}, "250"},
		"empty defaults":  {config.Cluster{MgmtVIP: mgmt, ScopeDefaults: &config.ScopeDefaults{GatewaySuffix: "1"}}, "250"},
		"a set one wins":  {config.Cluster{MgmtVIP: mgmt, ScopeDefaults: &config.ScopeDefaults{VIPSuffix: "7"}}, "7"},
		"unreadable mgmt": {config.Cluster{MgmtVIP: &config.MgmtVIPConfig{VIP: "x"}}, ""},
	} {
		if got := scopeVIPSuffix(tc.c); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
