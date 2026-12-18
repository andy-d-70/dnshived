// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"dnshived/internal/addrprobe"
	"dnshived/internal/probehelper"
)

type vlanClientsRequest struct {
	Interface string `json:"interface"`
	VLANID    int    `json:"vlan_id"`
	Network   string `json:"network"`
	Source    string `json:"source,omitempty"`
}

type vlanClientsHelper interface {
	vlanIfaceHelper
	ARPSweep(parent string, vlanID int, network, source string) ([]addrprobe.Host, error)
}

var newClientsHelper = func(socket string) vlanClientsHelper { return probehelper.NewClient(socket) }

// vlanClientsHandler searches a VLAN for hosts, only when asked: nothing calls it on a schedule.
func vlanClientsHandler(cfg *ProbeConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req vlanClientsRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if cfg.ProbeHelperSocket == "" {
			http.Error(w, "no probe helper is configured on this host", http.StatusServiceUnavailable)
			return
		}
		dev := cfg.manualParent(req.Interface)
		if !slices.Contains(cfg.trunkParents(), dev) {
			http.Error(w, fmt.Sprintf("interface %q is not a trunk of this probe host", req.Interface), http.StatusBadRequest)
			return
		}
		if req.VLANID < 2 || req.VLANID > 4094 {
			http.Error(w, "a VLAN from 2 to 4094 is needed", http.StatusBadRequest)
			return
		}
		var source netip.Addr
		if req.Source != "" {
			a, err := netip.ParseAddr(req.Source)
			if err != nil {
				http.Error(w, "the address to use is not an IPv4 address", http.StatusBadRequest)
				return
			}
			source = a
		}
		network, err := netip.ParsePrefix(req.Network)
		if err == nil {
			_, err = addrprobe.SweepTargets(network, source)
		}
		if err != nil {
			http.Error(w, "network: "+err.Error(), http.StatusBadRequest)
			return
		}
		log.Printf("[PROBE:VLAN-CLIENTS] searching %s on %s", network, realIfaceName(dev, req.VLANID))
		hosts, err := searchVLAN(newClientsHelper(cfg.ProbeHelperSocket), cfg.knownVLANsPath(), dev, req)
		if err != nil {
			log.Printf("[PROBE:VLAN-CLIENTS:ERROR] %s: %v", realIfaceName(dev, req.VLANID), err)
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"clients": hosts}); err != nil {
			log.Printf("[PROBE:VLAN-CLIENTS:WARN] write response: %v", err)
		}
	}
}

// searchVLAN takes the manual probes' turn, so only one of them works on a VLAN at a time.
func searchVLAN(helper vlanClientsHelper, knownPath, dev string, req vlanClientsRequest) ([]addrprobe.Host, error) {
	wait := time.NewTimer(vlanProbeTurnWait)
	defer wait.Stop()
	select {
	case vlanProbeTurn <- struct{}{}:
	case <-wait.C:
		return nil, errors.New("another manual VLAN probe is still running, try again in a few seconds")
	}
	defer func() { <-vlanProbeTurn }()

	key := vlanKey(dev, req.VLANID)
	markProbing(key, true)
	defer markProbing(key, false)
	done, err := bringUpVLAN(helper, knownPath, dev, req.VLANID)
	if err != nil {
		return nil, err
	}
	defer done()
	return helper.ARPSweep(dev, req.VLANID, req.Network, req.Source)
}
