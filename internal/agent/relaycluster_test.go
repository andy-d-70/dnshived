// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"

	"dnshived/internal/config"
)

// The relay render converts locally served scopes from the same answer the central dnsmasq gets, so the
// cluster copy it receives must carry the cluster-wide DHCP inputs too.
func TestAgent_relayClusterCarriesDHCPInputs(t *testing.T) {
	a := newTestAgent("", map[string]config.ScopeConfig{"office": {Parent: "ens19", VLANID: 42}})
	a.defaultDHCPOptions = []string{"option:ntp-server,10.0.0.1"}
	a.SetNodeIPSuffixes(map[string]string{config.RoleCore1: ".11"})
	c := a.relayCluster(a.allScopes())
	if len(c.DefaultDHCPOptions) != 1 || c.ScopeDefaults == nil || c.ScopeDefaults.NodeIPSuffixes[config.RoleCore1] != ".11" {
		t.Fatalf("relay cluster copy lacks the DHCP inputs: %+v", c)
	}
}
