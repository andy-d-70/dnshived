// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/relayrender"
)

// An "add option"/"add record" button writes into the element with the id it was built for; without that id the
// button silently does nothing.
func TestBuildersHaveTheirTextarea(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(b)
	}
	calls := regexp.MustCompile(`BuilderHTML\("([a-z0-9_]+)"`).FindAllStringSubmatch(all.String(), -1)
	if len(calls) == 0 {
		t.Fatal("no builder calls found")
	}
	for _, c := range calls {
		if !strings.Contains(all.String(), `<textarea id="`+c[1]+`"`) && !regexp.MustCompile(`<textarea [^>]*id="`+c[1]+`"`).MatchString(all.String()) {
			t.Errorf("builder for %q has no textarea with that id", c[1])
		}
	}
}

// Every entry the builder offers must give a line the DHCP server accepts.
func TestDHCPOptionCatalogGivesValidLines(t *testing.T) {
	for _, o := range dhcpOptionCatalog {
		value, _, _ := strings.Cut(o.Hint, " ")
		switch {
		case o.Code == 19 || o.Code == 46:
			value = "1"
		case o.Code == 40:
			value = "example.lan"
		case value == "":
			value = "192.0.2.1"
		}
		if err := relayrender.CheckDHCPOption("option:"+o.Name+","+value, "lan"); err != nil {
			t.Errorf("option %d (%s): %v", o.Code, o.Name, err)
		}
	}
}

func TestDefaultOptionsNamesTheScopesNotReached(t *testing.T) {
	d := buildDHCPConfigFormData(config.Cluster{Scopes: map[string]config.ScopeConfig{
		"plain": {VLANID: 1}, "own": {VLANID: 2, DHCPOptions: []string{"42,192.0.2.1"}},
	}}, NodeConfig{})
	if got := d.OwnOptionScopes(); len(got) != 1 || got[0] != "own" {
		t.Errorf("got %v", got)
	}
}
