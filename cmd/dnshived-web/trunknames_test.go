// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"maps"
	"testing"

	"dnshived/internal/config"
)

func TestTrunkHints(t *testing.T) {
	p := &config.Platform{
		Mgmt: "mgmt", Workers: []string{"trunk1", "trunk2", "ens21"},
		MgmtOverrides: map[string]string{"core-1": "ens18"},
		WorkerOverrides: map[string]map[string]string{
			"core-2": {"trunk1": "ens19", "trunk2": "enp2s0"},
			"core-1": {"trunk1": "ens19", "trunk2": "ens20"},
		},
	}
	want := map[string]trunkHint{
		"mgmt":   {" · ens18", "core-1: ens18"},
		"trunk1": {" · ens19", "core-1: ens19, core-2: ens19"},
		"trunk2": {" · differs per core", "core-1: ens20, core-2: enp2s0"},
	}
	if got := trunkHints(p); !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := trunkHints(&config.Platform{Workers: []string{"ens19"}}); len(got) != 0 {
		t.Errorf("a real interface name needs no hint: %v", got)
	}
	if got := trunkHints(nil); got != nil {
		t.Errorf("no platform: %v", got)
	}
}
