// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/http"

	"dnshived/internal/datastore"
	"dnshived/internal/loglevel"
	"dnshived/internal/reachtargets"
)

type reachTargetsRequest struct {
	Actor   string   `json:"actor"`
	Targets []string `json:"targets"`
}

// handleSetReachTargets replaces the cluster's reachability targets through the configuration journal; an empty list
// means the default gateway alone.
func handleSetReachTargets(cfgPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req reachTargetsRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.Actor == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": `send {"actor": ..., "targets": [1, 3 or 5 IPv4 addresses]}`})
			return
		}
		if err := reachtargets.Validate(req.Targets); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		j := cfgJournal.Load()
		if j == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "this cluster runs without the configuration journal; set reach_targets with the full configuration (POST /api/v1/config)"})
			return
		}
		cfgWriteMu.Lock()
		defer cfgWriteMu.Unlock()
		cur, err := datastore.Load(cfgPath)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		next := *cur
		next.ReachTargets = nil
		if len(req.Targets) > 0 {
			next.ReachTargets = append([]string(nil), req.Targets...)
		}
		if err := j.saveThroughJournal(cur, &next, req.Actor); err != nil {
			writeJSON(w, proposeStatus(err), map[string]string{"error": err.Error()})
			return
		}
		if saved, err := datastore.Load(cfgPath); err == nil {
			currentConfig.Store(saved)
			if m := reachMon.Load(); m != nil {
				m.SetTargets(saved.ReachTargets)
			}
		}
		loglevel.Infof("[API:REACH] %s set the reachability targets to %v", req.Actor, req.Targets)
		writeJSON(w, http.StatusOK, map[string]any{"reach_targets": req.Targets, "status": reachStatus()})
	}
}
