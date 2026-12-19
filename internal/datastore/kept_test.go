// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package datastore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"dnshived/internal/config"
)

func keptConfig() *config.Cluster {
	return &config.Cluster{SchemaVersion: 2, ClusterID: "c", NodeID: "n", Role: config.RoleCore1,
		ControlAddr: "10.0.0.1:9443", DataDir: "/var/lib/dnshived", BindAddr: ":9443",
		Peers: []string{"10.0.0.2:9443"}, PSK: "0123456789abcdef0123456789abcdef",
		Platform: &config.Platform{Mgmt: "eth0", Workers: []string{"ens19"}},
		Scopes: map[string]config.ScopeConfig{"office": {Parent: "ens19", VLANID: 10, VRRPID: 10,
			PreferredWorker: config.RoleCore1, VIP: "10.1.0.1/24", Gateway: "10.1.0.254",
			DHCPRange:    [2]string{"10.1.0.100", "10.1.0.200"},
			Reservations: []config.Reservation{{MAC: "02:00:00:00:00:01", IP: "10.1.0.11"}}}},
	}
}

func sameAsFiles(t *testing.T, path string) *config.Cluster {
	t.Helper()
	held, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(held)
	b, _ := json.Marshal(file)
	if string(a) != string(b) {
		t.Fatalf("held differs from the files:\n%s\n%s", a, b)
	}
	return held
}

func TestKept(t *testing.T) {
	for _, split := range []bool{false, true} {
		t.Run(map[bool]string{false: "one file", true: "split"}[split], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cluster.json")
			if err := config.Save(path, keptConfig()); err != nil {
				t.Fatal(err)
			}
			if split {
				if _, err := config.MigrateToSplit(path); err != nil {
					t.Fatal(err)
				}
			}
			Keep(path, true)
			defer Keep(path, false)

			c := sameAsFiles(t, path)
			sc := c.Scopes["office"]
			sc.Reservations[0].IP = "changed"
			c.Peers[0] = "changed"
			sameAsFiles(t, path)

			next := keptConfig()
			next.LogLevel = "debug"
			if err := Save(path, next); err != nil {
				t.Fatal(err)
			}
			next.Peers[0] = "changed after the save"
			if got := sameAsFiles(t, path); got.LogLevel != "debug" {
				t.Fatalf("own save: %q", got.LogLevel)
			}

			outside := keptConfig()
			outside.LogLevel = "warning"
			if err := config.Save(path, outside); err != nil {
				t.Fatal(err)
			}
			if got := sameAsFiles(t, path); got.LogLevel != "warning" {
				t.Fatalf("a write from outside must be seen: %q", got.LogLevel)
			}

			build := 0
			count := func(*config.Cluster) (any, error) { build++; return build, nil }
			for range 2 {
				if _, _, err := Memo(path, "k", count); err != nil {
					t.Fatal(err)
				}
			}
			Forget(path)
			if v, _, err := Memo(path, "k", count); err != nil || v != 2 || build != 2 {
				t.Fatalf("built %d times, %v", build, err)
			}
			if split {
				// A part changed by someone else is not rewritten by a save that leaves it alone: that must be seen.
				sameAsFiles(t, path)
				parts, err := filepath.Glob(filepath.Join(config.SplitDir(path), "scopes", "*.json"))
				if err != nil || len(parts) == 0 {
					t.Fatalf("no scope part: %v", err)
				}
				if err := os.WriteFile(parts[0], []byte("{}"), 0o640); err != nil {
					t.Fatal(err)
				}
				other := keptConfig()
				other.LogLevel = "info"
				if err := Save(path, other); err != nil {
					t.Fatal(err)
				}
				_, ferr := config.Load(path)
				if _, err := Load(path); (err == nil) != (ferr == nil) {
					t.Fatalf("held hides what is on disk: %v / %v", err, ferr)
				}
			}
			if !split {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if _, err := Load(path); err == nil {
					t.Fatal("a removed file must not be served from memory")
				}
			}
		})
	}
}
