// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package cfgjournal

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"dnshived/internal/config"
)

func nodeTestCluster() *config.Cluster {
	return &config.Cluster{
		SchemaVersion: 2, ConfigRevision: 41, ClusterID: "c1", NodeID: "n1", Role: "core-1", PSK: "secret",
		Peers:            []string{"192.0.2.2:9443"},
		GlobalDNSRecords: []config.DNSRecord{{Name: "g.example.", Type: "A", Value: "192.0.2.9", TTL: 60}},
		Scopes: map[string]config.ScopeConfig{
			"a": {Parent: "eth0", VLANID: 10, VIP: "192.0.2.1/24", NodeIP: "192.0.2.11/24", DHCPRange: [2]string{"192.0.2.100", "192.0.2.200"}, Gateway: "192.0.2.254"},
			"b": {Parent: "eth0", VLANID: 11, VIP: "198.51.100.1/24", DHCPRange: [2]string{"198.51.100.100", "198.51.100.200"}},
		},
	}
}

func canonical(t *testing.T, c *config.Cluster) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if b, err = json.Marshal(v); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNodeFile_JoinedWithTheTreeItIsTheSameConfiguration(t *testing.T) {
	c := nodeTestCluster()
	raw, err := NodeFile(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"g.example", "dhcp_range", "192.0.2.254"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("the node file holds shared data: %s", secret)
		}
	}
	tree, err := Replicated(c)
	if err != nil {
		t.Fatal(err)
	}
	back, err := FromNodeFile(raw, tree)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canonical(t, back), canonical(t, c); got != want {
		t.Fatalf("round trip\n got %s\nwant %s", got, want)
	}
	again, err := NodeFile(back)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("the node file changed on the way: %v", err)
	}
}

// A version that does not know node files must refuse one: reading it as a configuration would serve no scopes.
func TestNodeFile_IsNotLoadedAsAConfiguration(t *testing.T) {
	raw, err := NodeFile(nodeTestCluster())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cluster.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); !errors.Is(err, config.ErrNodeFile) {
		t.Fatalf("load of a node file: %v", err)
	}
}
