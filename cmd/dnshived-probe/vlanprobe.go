package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"dnshived/internal/dhcpprobe"
	"dnshived/internal/probehelper"
)

type vlanProbeRequest struct {
	Interface string   `json:"interface"`
	VLANID    int      `json:"vlan_id"`
	Discover  bool     `json:"discover,omitempty"`
	ARP       []string `json:"arp,omitempty"`
}

type vlanProbeResponse struct {
	Offers []probehelper.DHCPOffer `json:"offers,omitempty"`
	InUse  []string                `json:"in_use,omitempty"`
}

var (
	vlanProbeTurn      = make(chan struct{}, 1)
	vlanProbeTurnWait  = 10 * time.Second
	vlanProbeSettle    = 300 * time.Millisecond
	vlanProbeRequest55 = []byte{1, 3, 6, 15, 19, 26, 28, 33, 40, 41, 42, 43, 44, 46, 51, 66, 67, 119, 121, 150, 252}
)

// probingVLANs are the VLAN interfaces a manual probe is using right now; the sweeps must not delete them.
var (
	probingVLANsMu sync.Mutex
	probingVLANs   = map[string]bool{}
)

func markProbing(key string, on bool) {
	probingVLANsMu.Lock()
	defer probingVLANsMu.Unlock()
	if on {
		probingVLANs[key] = true
	} else {
		delete(probingVLANs, key)
	}
}

// deleteUnlessProbing runs del unless a manual probe holds the VLAN. The lock is kept during del, so a probe that
// starts meanwhile sees the interface gone and creates it again.
func deleteUnlessProbing(key string, del func() error) (busy bool, err error) {
	probingVLANsMu.Lock()
	defer probingVLANsMu.Unlock()
	if probingVLANs[key] {
		return true, nil
	}
	return false, del()
}

type vlanIfaceHelper interface {
	CreateInterface(parent string, vlanID int, addr string) error
	DeleteInterface(parent string, vlanID int, addr string) error
}

type vlanProbeHelper interface {
	vlanIfaceHelper
	ARPCheck(parent string, vlanID int, addrs []string) ([]string, error)
	DHCPDiscover(parent string, vlanID int, mac string, params []byte) ([]probehelper.DHCPOffer, error)
}

func vlanProbeHandler(cfg *ProbeConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req vlanProbeRequest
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
		if req.VLANID < 2 || req.VLANID > 4094 || (!req.Discover && len(req.ARP) == 0) {
			http.Error(w, "a VLAN from 2 to 4094 and something to do are needed", http.StatusBadRequest)
			return
		}
		resp, err := runVLANProbe(probehelper.NewClient(cfg.ProbeHelperSocket), cfg.knownVLANsPath(), dev, req)
		if err != nil {
			log.Printf("[PROBE:VLAN-PROBE:ERROR] %s: %v", realIfaceName(dev, req.VLANID), err)
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			log.Printf("[PROBE:VLAN-PROBE:WARN] write response: %v", err)
		}
	}
}

// runVLANProbe runs as a priority job on the trunk: after the probe that is running now, before all queued ones.
func runVLANProbe(helper vlanProbeHelper, knownPath, dev string, req vlanProbeRequest) (resp vlanProbeResponse, err error) {
	wait := time.NewTimer(vlanProbeTurnWait)
	defer wait.Stop()
	select {
	case vlanProbeTurn <- struct{}{}:
	case <-wait.C:
		return resp, errors.New("another manual VLAN probe is still running, try again in a few seconds")
	}
	defer func() { <-vlanProbeTurn }()

	err = errors.New("the probe stopped unexpectedly, see the probe host's log")
	probeScheduler.Submit(dev, true, func() { resp, err = probeVLAN(helper, knownPath, dev, req) })
	return resp, err
}

func probeVLAN(helper vlanProbeHelper, knownPath, dev string, req vlanProbeRequest) (resp vlanProbeResponse, err error) {
	key := vlanKey(dev, req.VLANID)
	markProbing(key, true)
	defer markProbing(key, false)

	done, err := bringUpVLAN(helper, knownPath, dev, req.VLANID)
	if err != nil {
		return resp, err
	}
	defer done()
	iface := realIfaceName(dev, req.VLANID)

	if req.Discover {
		if resp.Offers, err = discoverOnVLAN(helper, dev, req.VLANID); err != nil {
			return resp, fmt.Errorf("probe %s: %w", iface, err)
		}
	}
	if len(req.ARP) > 0 {
		if resp.InUse, err = helper.ARPCheck(dev, req.VLANID, req.ARP); err != nil {
			return resp, fmt.Errorf("address check on %s: %w", iface, err)
		}
	}
	return resp, nil
}

// bringUpVLAN creates the VLAN interface if it is not there; done removes what it created. The caller holds the
// VLAN's probing mark.
func bringUpVLAN(helper vlanIfaceHelper, knownPath, dev string, vlanID int) (done func(), err error) {
	iface := realIfaceName(dev, vlanID)
	if _, statErr := ifaceExistsFn(iface); statErr == nil {
		return func() {}, nil
	}
	if err := helper.CreateInterface(dev, vlanID, ""); err != nil {
		return nil, fmt.Errorf("create %s: %w", iface, err)
	}
	time.Sleep(vlanProbeSettle)
	return func() {
		// A scope or manual probe may have claimed the VLAN while we listened.
		if _, known := loadKnownVLANs(knownPath)[vlanKey(dev, vlanID)]; known {
			return
		}
		if derr := helper.DeleteInterface(dev, vlanID, ""); derr != nil {
			log.Printf("[PROBE:VLAN-PROBE:ERROR] remove temporary %s: %v", iface, derr)
		}
	}, nil
}

// The interface has no address, so the exchange runs on a packet socket in the helper.
func discoverOnVLAN(helper vlanProbeHelper, dev string, vlanID int) ([]probehelper.DHCPOffer, error) {
	unlock := dhcpprobe.LockInterface(realIfaceName(dev, vlanID))
	defer unlock()
	mac := stableMAC(fmt.Sprintf("vlan-probe|%s|%d", dev, vlanID))
	return helper.DHCPDiscover(dev, vlanID, mac.String(), vlanProbeRequest55)
}
