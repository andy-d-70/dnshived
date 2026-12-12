// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"dnshived/internal/addrprobe"
	"dnshived/internal/config"
)

const (
	pingMaxAddresses = 256
	pingParallel     = 16
	pingWait         = time.Second
	pingMaxRequest   = 64 << 10

	pingAnswers  = "answers"
	pingNoAnswer = "no answer"
)

type pingRequest struct {
	IPs []string `json:"ips"`
}

type pingReply struct {
	Results map[string]string `json:"results"`
}

// pingAddresses sends one ICMP echo to every address, a few at a time. Only host addresses of the scope's own
// network are pinged, so the endpoint cannot be used to scan elsewhere.
func pingAddresses(ctx context.Context, scope config.ScopeConfig, ips []string, ping func(context.Context, [4]byte) (bool, error)) map[string]string {
	out := make(map[string]string, len(ips))
	vip, vipErr := netip.ParsePrefix(scope.VIP)
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, pingParallel)
	for _, text := range ips {
		ip, err := netip.ParseAddr(text)
		if err != nil || !ip.Is4() || vipErr != nil || !vip.Masked().Contains(ip) || ip == vip.Masked().Addr() {
			mu.Lock()
			out[text] = "not an address of this scope"
			mu.Unlock()
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			one, cancel := context.WithTimeout(ctx, pingWait)
			defer cancel()
			answered, err := ping(one, ip.As4())
			result := pingNoAnswer
			switch {
			case err != nil:
				result = "could not ping: " + err.Error()
			case answered:
				result = pingAnswers
			}
			mu.Lock()
			out[text] = result
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func leasePingHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req pingRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, pingMaxRequest)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		if len(req.IPs) == 0 || len(req.IPs) > pingMaxAddresses {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "give 1 to 256 addresses"})
			return
		}
		scope, ok := currentConfig.Load().Scopes[r.PathValue("scope")]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown scope"})
			return
		}
		writeJSON(w, http.StatusOK, pingReply{Results: pingAddresses(r.Context(), scope, req.IPs, addrprobe.ICMP)})
	}
}
