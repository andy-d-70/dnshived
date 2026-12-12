// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package configimport

import (
	"testing"

	"dnshived/internal/config"
)

func TestSanitizeScope_KeepsPerNodeAddressesOfThisClusterOnly(t *testing.T) {
	t.Parallel()
	sc := config.ScopeConfig{NodeIPOverrides: map[string]string{"core-1": "10.0.0.9/24"}, RebalanceApprovedAt: 5, ParkedNote: &config.ParkedNote{At: 1}}
	own := sanitizeScope(sc, true)
	if own.NodeIPOverrides["core-1"] == "" || own.RebalanceApprovedAt != 0 || own.ParkedNote != nil {
		t.Errorf("own cluster: %+v", own)
	}
	if other := sanitizeScope(sc, false); other.NodeIPOverrides != nil {
		t.Errorf("other cluster: %+v", other)
	}
}
