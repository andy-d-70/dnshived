// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"

	"dnshived/internal/daemonstatus"
)

func TestUnitActions_InvalidateUnitSnapshot(t *testing.T) {
	a := &Agent{}
	actions := map[string]func(){
		"restartRelayUnit":        func() { a.restartRelayUnit() },
		"stopDNSRelayUnit":        func() { a.stopDNSRelayUnit() },
		"restartCoreDHCPUnit":     func() { a.restartCoreDHCPUnit() },
		"reloadCoreDNSUnit":       func() { a.reloadCoreDNSUnit() },
		"ensureKeepalivedRunning": func() { a.ensureKeepalivedRunning() },
		"stopDnsmasqUnit":         func() { a.stopDnsmasqUnit("office") },
	}
	for name, act := range actions {
		queries := 0
		a.units = nil
		a.unitsOnce.Do(func() {})
		a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
			queries++
			return map[string]daemonstatus.Status{"dnshived-dhcp-relay.service": {ActiveState: "active"}}
		})
		a.unitActive("dnshived-dhcp-relay.service")
		act()
		a.unitActive("dnshived-dhcp-relay.service")
		if queries != 2 {
			t.Errorf("%s: %d snapshot queries around the action, want 2 (action must invalidate)", name, queries)
		}
	}
}

func TestLeftoverDnsmasq_StopsOnlyARunningUnitOrWhenUnknown(t *testing.T) {
	a := &Agent{}
	a.unitsOnce.Do(func() {})
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
		return map[string]daemonstatus.Status{
			"dnshived-dnsmasq@core-dhcp.service": {ActiveState: "active"},
			"dnshived-dnsmasq@old.service":       {ActiveState: "active"},
			"dnshived-dnsmasq@gone.service":      {ActiveState: "failed"},
		}
	})
	for scope, want := range map[string]bool{"old": true, "gone": false, "office": false} {
		if got := a.leftoverDnsmasq(scope); got != want {
			t.Errorf("%s: %v, want %v", scope, got, want)
		}
	}
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
		return map[string]daemonstatus.Status{"dnshived-dnsmasq@*.service": {Unit: "dnshived-dnsmasq@*.service", Error: "systemctl show: timeout"}}
	})
	if !a.leftoverDnsmasq("office") {
		t.Error("when systemd cannot be asked, the unit must be stopped as before")
	}
}
