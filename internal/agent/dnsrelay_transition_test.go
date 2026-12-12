// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/daemonstatus"
)

func TestApplyDNSRelayConfig_WaitsWhileTheUnitIsStartingOrStopping(t *testing.T) {
	for _, state := range []string{"activating", "deactivating", "reloading"} {
		a := appliedAgent(t, state, 0)
		if !a.unitInTransition("u.service") {
			t.Errorf("%s: unitInTransition = false", state)
		}
	}
	for _, state := range []string{"active", "inactive", "failed"} {
		if appliedAgent(t, state, 0).unitInTransition("u.service") {
			t.Errorf("%s: unitInTransition = true", state)
		}
	}

	a := &Agent{dataDir: t.TempDir()}
	a.unitsOnce.Do(func() {})
	a.units = daemonstatus.NewCacheForTest(func([]string) map[string]daemonstatus.Status {
		return map[string]daemonstatus.Status{"dnshived-dnsrelay.service": {ActiveState: "deactivating"}}
	})
	restarted, throttled, err := a.applyDNSRelayConfig(map[string]config.ScopeConfig{})
	if err != nil || restarted || !throttled {
		t.Errorf("deactivating DNS relay: restarted=%v throttled=%v err=%v, want a wait without any restart", restarted, throttled, err)
	}
}
