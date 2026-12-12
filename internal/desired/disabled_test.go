// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package desired

import (
	"testing"

	"dnshived/internal/config"
)

func TestScopesFromConfig_CarriesDisabled(t *testing.T) {
	defs := ScopesFromConfig(map[string]config.ScopeConfig{"off": {DNSMasqDisabled: true}})
	if len(defs) != 1 || !defs[0].Disabled {
		t.Fatalf("defs = %+v, want one disabled definition", defs)
	}
}
