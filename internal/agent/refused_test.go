// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"strings"
	"testing"
)

func TestRefusedConfig_QuotesTheLineAndIsForgottenWithoutDnsmasq(t *testing.T) {
	why := quoteRefusedLine("dnsmasq: bad option at line 2 of /run/x.conf.new", "/run/x.conf.new", "a\ndhcp-option=oops\nb")
	if !strings.HasSuffix(why, `: "dhcp-option=oops"`) {
		t.Errorf("why %q", why)
	}
	for _, other := range []string{"dnsmasq: failed to create listening socket", "bad option at line 9 of /run/x.conf.new", "bad option at line 1 of /etc/other"} {
		if got := quoteRefusedLine(other, "/run/x.conf.new", "a"); got != other {
			t.Errorf("%q became %q", other, got)
		}
	}
	a := &Agent{refusedConfigs: map[string]refusedConfig{"p": {why: "x", what: "central DHCP"}}}
	if len(a.RefusedConfigs()) != 1 {
		t.Fatal("not reported")
	}
	a.SetOwnServers(true)
	if got := a.RefusedConfigs(); len(got) != 0 {
		t.Errorf("still reported: %v", got)
	}
}
