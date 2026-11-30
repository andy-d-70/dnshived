// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestParseOSRelease(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n", "debian-13"},
		{"NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"10.0\"\n", "rocky-10.0"},
		{"ID=centos\nVERSION_ID=\"9\"\n", "centos-9"},
		{"ID=arch\n", "arch"},
		{"garbage", ""},
	} {
		if got := parseOSRelease(strings.NewReader(tt.in)); got != tt.want {
			t.Errorf("%q: %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestFeaturesOf_CountsOwnDHCPScopes(t *testing.T) {
	c := &config.Cluster{OutageRulesActive: true, Scopes: map[string]config.ScopeConfig{
		"a": {DHCPLocalServer: true}, "b": {}, "c": {DHCPLocalServer: true},
	}}
	f := featuresOf(c)
	if f.OwnDHCPScopes != 2 || !f.OutageRules {
		t.Errorf("%+v", f)
	}
}
