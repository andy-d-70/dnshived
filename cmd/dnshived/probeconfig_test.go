// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/identity"
)

func TestProbeConfig_ConcurrentRequestsShareOneEncoding(t *testing.T) {
	path := writeBaseConfig(t)
	var builds atomic.Int32
	h := probeConfigHandler(func() string { return path }, identity.Identity{NodeID: "n1", Role: config.RoleCore1, Incarnation: 7},
		func(*config.Cluster) []probeConfigNode {
			builds.Add(1)
			return []probeConfigNode{{Name: config.RoleCore1}}
		})
	get := func() map[string]any {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodGet, "/api/v1/probe-config", nil))
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%d %v %s", w.Code, err, w.Body.String())
		}
		return out
	}
	var wg sync.WaitGroup
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			get()
		}()
	}
	wg.Wait()
	if builds.Load() != 1 {
		t.Fatalf("%d encodings for 100 requests at once", builds.Load())
	}
	for _, key := range []string{"node_id", "role", "scopes", "incarnation", "default_dns_checks", "cluster_has_upstream", "cluster_nodes"} {
		if _, ok := get()[key]; !ok {
			t.Errorf("field %s is missing", key)
		}
	}

	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	next := officeUpdate("info")
	c.Scopes = next.Scopes
	if err := config.Save(path, c); err != nil {
		t.Fatal(err)
	}
	if scopes, _ := get()["scopes"].(map[string]any); scopes["office"] == nil {
		t.Error("a changed configuration must be answered at once")
	}
}
