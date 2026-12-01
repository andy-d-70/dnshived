// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package configimport

import (
	"testing"

	"dnshived/internal/config"
)

func TestAliasOf_SameAnswerOnEveryCore(t *testing.T) {
	p := &config.Platform{
		Mgmt: config.MgmtAlias, Workers: []string{"trunk1", "trunk2"},
		WorkerOverrides: map[string]map[string]string{
			config.RoleCore1: {"trunk1": "ens19", "trunk2": "ens20"},
			config.RoleCore3: {"trunk1": "eth1", "trunk2": "eth2"},
		},
		MgmtOverrides: map[string]string{config.RoleCore1: "ens18", config.RoleCore3: "eth0"},
	}
	for parent, want := range map[string]string{"ens19": "trunk1", "ens20": "trunk2", "eth2": "trunk2", "ens18": "mgmt", "eth0": "mgmt", "trunk1": "", "eth7": "", "": ""} {
		if got := aliasOf(p, parent); got != want {
			t.Errorf("aliasOf(%q) = %q, want %q", parent, got, want)
		}
	}
	old := &config.Platform{Mgmt: "ens18", Workers: []string{"ens19"},
		WorkerOverrides: map[string]map[string]string{config.RoleCore1: {"ens19": "eth1"}}}
	if got := aliasOf(old, "eth1"); got != "" {
		t.Errorf("aliasOf on a cluster without aliases = %q, want \"\" (no change)", got)
	}
}
