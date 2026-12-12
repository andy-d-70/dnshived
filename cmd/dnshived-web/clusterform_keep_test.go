// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"testing"

	"dnshived/internal/access"
	"dnshived/internal/config"
)

func TestKeepUnshownClusterFields(t *testing.T) {
	t.Parallel()
	current := config.Cluster{
		Access:       &access.Config{Mode: access.ModeReport},
		ParkedScopes: map[string]config.ScopeConfig{"guest": {VLANID: 110}},
		ReachTargets: []string{"10.0.0.1"},
	}
	payload := configPushPayload{LogLevel: "debug"}
	keepUnshownClusterFields(&payload, current)
	if len(payload.Access) == 0 || payload.ParkedScopes == nil || len(*payload.ParkedScopes) != 1 || payload.ReachTargets == nil || len(payload.Base) == 0 || payload.LogLevel != "debug" {
		t.Fatalf("payload %+v", payload)
	}
	form := []string{}
	payload = configPushPayload{ReachTargets: &form}
	keepUnshownClusterFields(&payload, current)
	if len(*payload.ReachTargets) != 0 {
		t.Error("a list the form cleared must stay cleared")
	}
}
