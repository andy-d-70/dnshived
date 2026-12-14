// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package relayrender

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

// One option line the server cannot send must not stop it answering the scope where nothing else would.
func TestBadOptionLineIsSkippedNotFatal(t *testing.T) {
	cluster := config.Cluster{OwnServers: true, Scopes: map[string]config.ScopeConfig{"lan": {
		Parent: "ens19", VLANID: 10, VIP: "192.0.2.254/24", NodeIP: "192.0.2.2/24", Gateway: "192.0.2.1",
		DHCPRange:   [2]string{"192.0.2.100", "192.0.2.200"},
		DHCPOptions: []string{"option:wpad,http://x", "252,http://wpad.example/wpad.dat"},
	}}}
	if _, why := serveScope(cluster, "lan", Options{}); why == "" {
		t.Error("a check before a switch or change must still refuse the line")
	}
	sc, why := serveScope(cluster, "lan", Options{SkipBadOptions: true})
	if why != "" || len(sc.Options) != 1 || sc.Options[0].Code != 252 {
		t.Fatalf("why %q, scope %+v", why, sc)
	}
	got := SkippedOptions(cluster)
	if len(got) != 1 || !strings.Contains(got[0], "option:wpad") || strings.Contains(got[0], "not converted") {
		t.Errorf("skipped: %q", got)
	}
}
