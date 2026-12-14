// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func baseHash(t *testing.T, dir string) (hash string, m Manifest) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, manifestFileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, ref := range m.Parts {
		if ref.Kind == PartBase {
			return ref.Hash, m
		}
	}
	t.Fatal("no base part")
	return "", m
}

func TestBaseHashStaysReadableForOlderVersions(t *testing.T) {
	dir := t.TempDir()
	c := splitFixture()
	if err := SaveSplit(dir, c); err != nil {
		t.Fatal(err)
	}
	plain, _ := baseHash(t, dir)

	c.OwnServers, c.KeepDnsmasq, c.DNSRebindProtection, c.DNSRebindAllow = true, true, true, []string{"corp.example"}
	if err := SaveSplit(dir, c); err != nil {
		t.Fatal(err)
	}
	later, m := baseHash(t, dir)
	if later != plain {
		t.Fatalf("base hash %s, want the one without the new settings %s", later, plain)
	}
	got, err := LoadSplit(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !got.OwnServers || !got.KeepDnsmasq || !got.DNSRebindProtection || len(got.DNSRebindAllow) != 1 {
		t.Fatal("the new settings were not stored")
	}

	// Files of a development build hash them too.
	for i := range m.Parts {
		if m.Parts[i].Kind == PartBase {
			m.Parts[i].Hash = shortHash(baseReplicated(got))
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSplit(dir); err != nil {
		t.Fatal(err)
	}
}
