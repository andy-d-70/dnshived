// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"dnshived/internal/config"
	"dnshived/internal/helper"
)

// startBatchHelper is a fake helper. old answers the batch commands as a helper without them does; failScope gets a
// per-item error.
func startBatchHelper(t *testing.T, old bool, failScope string) (sock string, requests func() []helper.Request) {
	t.Helper()
	var mu sync.Mutex
	var got []helper.Request
	sock = filepath.Join(t.TempDir(), "helper.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req helper.Request
			if json.NewDecoder(conn).Decode(&req) == nil {
				mu.Lock()
				got = append(got, req)
				mu.Unlock()
				resp := helper.Response{OK: true}
				switch req.Command {
				case "create-interfaces", "delete-interfaces":
					if old {
						resp = helper.Response{Error: "unknown command: " + req.Command}
						break
					}
					for _, it := range req.Items {
						msg := ""
						if it.Scope == failScope {
							msg = "boom"
						}
						resp.Results = append(resp.Results, msg)
					}
				}
				json.NewEncoder(conn).Encode(resp)
			}
			conn.Close()
		}
	}()
	return sock, func() []helper.Request {
		mu.Lock()
		defer mu.Unlock()
		return append([]helper.Request(nil), got...)
	}
}

func batchScopes(n int) (map[string]config.ScopeConfig, []string) {
	scopes := map[string]config.ScopeConfig{}
	var names []string
	for i := range n {
		name := fmt.Sprintf("s%03d", i)
		scopes[name] = config.ScopeConfig{Parent: "tp0", VLANID: 100 + i, NodeIP: "10.0.0.2/24"}
		names = append(names, name)
	}
	return scopes, names
}

func commands(reqs []helper.Request) map[string]int {
	out := map[string]int{}
	for _, r := range reqs {
		out[r.Command]++
	}
	return out
}

func TestCreateInterfacesInBatches(t *testing.T) {
	scopes, names := batchScopes(130)
	sock, requests := startBatchHelper(t, false, "s007")
	a := newTestAgent("psk", scopes)
	a.SetHelper(helper.NewClient(sock))

	done := a.createInterfaces(names, scopes)
	if len(done) != 129 || done["s007"] || !done["s129"] {
		t.Fatalf("done %d, s007=%v s129=%v", len(done), done["s007"], done["s129"])
	}
	var sizes []int
	for _, r := range requests() {
		if r.Command != "create-interfaces" {
			t.Fatalf("unexpected %s", r.Command)
		}
		sizes = append(sizes, len(r.Items))
	}
	if !reflect.DeepEqual(sizes, []int{64, 64, 2}) {
		t.Fatalf("batch sizes %v", sizes)
	}
	first := requests()[0].Items[0]
	if first.Scope != "s000" || first.Parent != "tp0" || first.VLANID != 100 || first.NodeIP != "10.0.0.2/24" {
		t.Fatalf("item %+v", first)
	}
}

func TestCreateInterfacesOldHelper(t *testing.T) {
	scopes, names := batchScopes(130)
	sock, requests := startBatchHelper(t, true, "")
	a := newTestAgent("psk", scopes)
	a.SetHelper(helper.NewClient(sock))

	if done := a.createInterfaces(names, scopes); len(done) != 0 {
		t.Fatalf("done %v", done)
	}
	if got := commands(requests()); got["create-interfaces"] != 1 {
		t.Fatalf("an old helper is asked once: %v", got)
	}
}

func TestDeleteInterfacesBatchAndFallback(t *testing.T) {
	for _, tc := range []struct {
		name    string
		old     bool
		fail    string
		batches int
		singles int
	}{
		{"batch", false, "", 2, 0},
		{"one refused", false, "s003", 2, 1},
		{"old helper", true, "", 1, 70},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scopes, names := batchScopes(70)
			sock, requests := startBatchHelper(t, tc.old, tc.fail)
			a := newTestAgent("psk", scopes)
			a.SetHelper(helper.NewClient(sock))
			var targets []scopeTarget
			for _, n := range names {
				targets = append(targets, scopeTarget{n, scopes[n]})
			}
			a.deleteInterfaces(targets)
			got := commands(requests())
			if got["delete-interfaces"] != tc.batches || got["delete-interface"] != tc.singles {
				t.Fatalf("requests %v", got)
			}
		})
	}
}
