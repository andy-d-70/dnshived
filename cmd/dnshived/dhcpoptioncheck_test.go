// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/config"
)

func TestNewDHCPOptionLinesAreChecked(t *testing.T) {
	with := func(def, scope []string) *config.Cluster {
		return &config.Cluster{DefaultDHCPOptions: def, Scopes: map[string]config.ScopeConfig{"lan": {DHCPOptions: scope}}}
	}
	good, bad := "252,http://wpad.example/wpad.dat", "option:wpad,http://x"
	if err := checkNewDHCPOptions(with(nil, nil), with([]string{good}, []string{good})); err != nil {
		t.Errorf("good lines refused: %v", err)
	}
	for name, next := range map[string]*config.Cluster{"default": with([]string{bad}, nil), "scope": with(nil, []string{bad})} {
		if checkNewDHCPOptions(with(nil, nil), next) == nil {
			t.Errorf("%s: a bad new line was accepted", name)
		}
	}
	if err := checkNewDHCPOptions(with([]string{bad}, nil), with([]string{bad}, []string{good})); err != nil {
		t.Errorf("a line already stored blocks another change: %v", err)
	}
}
