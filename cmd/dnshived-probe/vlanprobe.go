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

type vlanProbeOffer struct {
	Server  string           `json:"server"`
	Offered string           `json:"offered"`
	Options map[uint8][]byte `json:"options"`
}

type vlanProbeResponse struct {
	Offers []vlanProbeOffer `json:"offers,omitempty"`
	InUse  []string         `json:"in_use,omitempty"`
}

// maxVLANProbeOffers bounds the answer: anything on the VLAN can reply, under as many server ids as it likes.
const maxVLANProbeOffers = 16

var (
	vlanProbeMu        sync.Mutex
	vlanProbeWait      = 4 * time.Second
	vlanProbeSettle    = 300 * time.Millisecond
	vlanProbeRequest55 = []byte{1, 3, 6, 15, 26, 28, 33, 42, 43, 44, 51, 66, 67, 119, 121, 150}
)

type vlanProbeHelper interface {
	CreateInterface(parent string, vlanID int, addr string) error
	DeleteInterface(parent string, vlanID int, addr string) error
	ARPCheck(parent string, vlanID int, addrs []string) ([]string, error)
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

func runVLANProbe(helper vlanProbeHelper, knownPath, dev string, req vlanProbeRequest) (resp vlanProbeResponse, err error) {
	if !vlanProbeMu.TryLock() {
		return resp, errors.New("another VLAN probe is running, try again in a few seconds")
	}
	defer vlanProbeMu.Unlock()

	iface := realIfaceName(dev, req.VLANID)
	if _, statErr := ifaceExistsFn(iface); statErr != nil {
		if err := helper.CreateInterface(dev, req.VLANID, ""); err != nil {
			return resp, fmt.Errorf("create %s: %w", iface, err)
		}
		defer func() {
			// A scope or manual probe may have claimed the VLAN while we listened.
			if _, known := loadKnownVLANs(knownPath)[vlanKey(dev, req.VLANID)]; known {
				return
			}
			if derr := helper.DeleteInterface(dev, req.VLANID, ""); derr != nil {
				log.Printf("[PROBE:VLAN-PROBE:ERROR] remove temporary %s: %v", iface, derr)
			}
		}()
		time.Sleep(vlanProbeSettle)
	}

	if req.Discover {
		opts := dhcpprobe.DefaultOptions()
		opts.MAC = stableMAC(fmt.Sprintf("vlan-probe|%s|%d", dev, req.VLANID))
		opts.Request = vlanProbeRequest55
		res, err := dhcpProbeFn(iface, vlanProbeWait, opts)
		if err != nil {
			return resp, fmt.Errorf("probe %s: %w", iface, err)
		}
		seen := map[string]bool{}
		for _, o := range res.Offers {
			server := o.ServerID.String()
			if o.ServerID == nil || seen[server] || len(resp.Offers) == maxVLANProbeOffers {
				continue
			}
			seen[server] = true
			resp.Offers = append(resp.Offers, vlanProbeOffer{Server: server, Offered: o.YourIP.String(), Options: o.Options})
		}
	}
	if len(req.ARP) > 0 {
		if resp.InUse, err = helper.ARPCheck(dev, req.VLANID, req.ARP); err != nil {
			return resp, fmt.Errorf("address check on %s: %w", iface, err)
		}
	}
	return resp, nil
}
