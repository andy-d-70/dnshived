// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"sync"
)

const (
	nameTestMax      = 64
	nameTestParallel = 8
	nameTestRuns     = 2
)

type nameTestQuery struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type nameTestRequest struct {
	Scope string          `json:"scope"`
	Names []nameTestQuery `json:"names"`
}

type nameTestResult struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Answered bool     `json:"answered"`
	RCode    int      `json:"rcode"`
	Data     []string `json:"data,omitempty"`
	Error    string   `json:"error,omitempty"`
}

type nameTestReply struct {
	Scope   string           `json:"scope"`
	Server  string           `json:"server"`
	Results []nameTestResult `json:"results"`
}

// nameTestView is replaced in tests.
var nameTestView = fetchAllScopes

// nameTestTarget picks the VIP to ask: the wanted scope's if this host has a leg there, else the first scope with one.
func nameTestTarget(cfg *ProbeConfig, want string, byNodeID map[string]probeConfigResponse) (scope, server string, err error) {
	scopes := map[string]remoteScope{}
	for _, id := range sortedNodeIDs(byNodeID) {
		for name, sc := range byNodeID[id].Scopes {
			if _, ok := scopes[name]; !ok {
				scopes[name] = sc
			}
		}
	}
	names := append([]string{want}, slices.Sorted(maps.Keys(scopes))...)
	for _, name := range names {
		sc, ok := scopes[name]
		if !ok {
			continue
		}
		vip := sc.VIP
		if pfx, err := netip.ParsePrefix(vip); err == nil {
			vip = pfx.Addr().String()
		}
		if _, err := netip.ParseAddr(vip); err != nil {
			continue
		}
		if _, run := resolveScopeTarget(cfg, name, byNodeID).base(); !run {
			continue
		}
		return name, vip, nil
	}
	return "", "", errors.New("this probe host has no leg on any scope it could ask")
}

func runNameTests(server string, queries []nameTestQuery) []nameTestResult {
	out := make([]nameTestResult, len(queries))
	slots := make(chan struct{}, nameTestParallel)
	var wg sync.WaitGroup
	for i, q := range queries {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			r := nameTestResult{Name: q.Name, Type: q.Type}
			res, err := dnsProbeFn(server, q.Name, q.Type, dnsQueryTimeout)
			if err != nil {
				r.Error = err.Error()
			} else {
				r.Answered, r.RCode, r.Data = res.Answered, res.RCode, res.All
			}
			out[i] = r
		}()
	}
	wg.Wait()
	return out
}

// nameTestHandler (POST /api/v1/name-test) asks a scope's DNS address for names, once each. Nothing is kept.
func nameTestHandler(cfg *ProbeConfig) http.HandlerFunc {
	runs := make(chan struct{}, nameTestRuns)
	return func(w http.ResponseWriter, r *http.Request) {
		var req nameTestRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if len(req.Names) == 0 || len(req.Names) > nameTestMax {
			http.Error(w, "1 to 64 names are needed", http.StatusBadRequest)
			return
		}
		for _, q := range req.Names {
			if q.Name == "" || len(q.Name) > 253 || q.Type == "" {
				http.Error(w, "every entry needs a name of at most 253 characters and a type", http.StatusBadRequest)
				return
			}
		}
		select {
		case runs <- struct{}{}:
			defer func() { <-runs }()
		default:
			http.Error(w, "name tests are already running, try again", http.StatusTooManyRequests)
			return
		}
		byNodeID, _, err := nameTestView(cfg)
		if err != nil {
			http.Error(w, "read the cluster's scopes: "+err.Error(), http.StatusBadGateway)
			return
		}
		scope, server, err := nameTestTarget(cfg, req.Scope, byNodeID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(nameTestReply{Scope: scope, Server: server, Results: runNameTests(server, req.Names)}); err != nil {
			log.Printf("[PROBE:NAME-TEST:WARN] write response: %v", err)
		}
	}
}
