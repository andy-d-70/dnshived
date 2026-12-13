// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"dnshived/internal/ifname"
	"dnshived/internal/rpfilter"
	"dnshived/internal/vlanlink"
)

// maxBatchItems bounds one create-interfaces or delete-interfaces request.
const maxBatchItems = 64

// InterfaceItem is one scope's interface in a batch request.
type InterfaceItem struct {
	Scope  string `json:"scope"`
	Parent string `json:"parent"`
	VLANID int    `json:"vlan_id"`
	VIP    string `json:"vip,omitempty"`
	NodeIP string `json:"node_ip,omitempty"`
}

var (
	createLinks  = vlanlink.Create
	deleteLinks  = vlanlink.Delete
	createSingle = createInterface
	deleteSingle = deleteInterface
)

// prepareTrunk does what creating one tagged interface does to its parent first.
var prepareTrunk = func(parent string) {
	if !isLinkUp(parent) {
		run("ip", "link", "set", parent, "up")
	}
	if err := rpfilter.DisableOnTrunk(parent); err != nil {
		log.Printf("[HELPER:WARN] %v", err)
	}
}

// batchCommand runs a batch and logs each interface as the single commands do.
func batchCommand(req Request) ([]string, error) {
	if len(req.Items) > maxBatchItems {
		return nil, fmt.Errorf("%d interfaces in one request, at most %d", len(req.Items), maxBatchItems)
	}
	do, verb := createInterfaces, "create-interface"
	if req.Command == "delete-interfaces" {
		do, verb = deleteInterfaces, "delete-interface"
	}
	results := do(req.Items)
	for i, msg := range results {
		if msg == "" {
			log.Printf("[HELPER:OK] %s %s", verb, req.Items[i].Scope)
		} else {
			log.Printf("[HELPER:ERROR] %s %s: %s", verb, req.Items[i].Scope, msg)
		}
	}
	return results, nil
}

func (it InterfaceItem) request() Request {
	return Request{Scope: it.Scope, Parent: it.Parent, VLANID: it.VLANID, VIP: it.VIP, NodeIP: it.NodeIP}
}

// check applies the same scope allowlist as the single commands, and the interface-name rule.
func (it InterfaceItem) check() error {
	allowedScopesMu.RLock()
	ok := allowedScopes[it.Scope]
	allowedScopesMu.RUnlock()
	if !ok {
		return fmt.Errorf("scope not allowed: %s", it.Scope)
	}
	if it.VLANID < 0 || it.VLANID > 4094 {
		return fmt.Errorf("invalid VLAN %d", it.VLANID)
	}
	return checkIfaceName(it.Parent)
}

// createInterfaces returns one error text (empty on success) per item. New VLAN interfaces are created over netlink;
// everything else, and whatever netlink refused, goes through createInterface, which handles existing and stale ones.
func createInterfaces(items []InterfaceItem) []string {
	results := make([]string, len(items))
	present := vlanDevices()
	prepared := map[string]bool{}
	var specs []vlanlink.Spec
	var specItem, single []int
	for i, it := range items {
		if err := it.check(); err != nil {
			results[i] = err.Error()
			continue
		}
		iface := ifname.InterfaceName(it.Parent, it.VLANID)
		key := it.Parent + " " + strconv.Itoa(it.VLANID)
		if _, err := os.Stat(filepath.Join(sysClassNet, iface)); it.VLANID == 0 || err == nil || present[key] {
			single = append(single, i)
			continue
		}
		if !prepared[it.Parent] {
			prepareTrunk(it.Parent)
			prepared[it.Parent] = true
		}
		spec := vlanlink.Spec{Name: iface, VLANID: it.VLANID}
		v, _ := readLinkAttr(ifname.Resolve(it.Parent), "ifindex")
		spec.Parent, _ = strconv.Atoi(v)
		var addrErr error
		if it.NodeIP != "" {
			spec.Addr, addrErr = netip.ParsePrefix(it.NodeIP)
		}
		if spec.Parent <= 0 || addrErr != nil {
			single = append(single, i)
			continue
		}
		present[key] = true
		specs = append(specs, spec)
		specItem = append(specItem, i)
	}
	if len(specs) > 0 {
		addrSnap.drop()
		for n, err := range createLinks(specs) {
			if err != nil {
				log.Printf("[HELPER:WARN] %v — trying %s on its own", err, specs[n].Name)
				single = append(single, specItem[n])
			}
		}
		addrSnap.drop()
	}
	for _, i := range single {
		if err := createSingle(items[i].request()); err != nil {
			results[i] = err.Error()
		}
	}
	return results
}

// vlanDevices lists the VLANs in use as "parent id".
func vlanDevices() map[string]bool {
	out := map[string]bool{}
	data, err := os.ReadFile(vlanConfigPath)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Split(line, "|"); len(f) == 3 {
			out[strings.TrimSpace(f[2])+" "+strings.TrimSpace(f[1])] = true
		}
	}
	return out
}

// deleteInterfaces returns one error text per item. The VLAN interfaces go in one group delete; if that is refused,
// they are deleted one by one as before.
func deleteInterfaces(items []InterfaceItem) []string {
	results := make([]string, len(items))
	var names []string
	var grouped, single []int
	for i, it := range items {
		if err := it.check(); err != nil {
			results[i] = err.Error()
			continue
		}
		if it.VLANID == 0 {
			single = append(single, i)
			continue
		}
		names = append(names, ifname.InterfaceName(it.Parent, it.VLANID))
		grouped = append(grouped, i)
	}
	if len(names) > 0 {
		addrSnap.drop()
		if err := deleteLinks(names); err != nil {
			log.Printf("[HELPER:WARN] group delete of %d interfaces: %v — deleting one by one", len(names), err)
			single = append(single, grouped...)
		}
		addrSnap.drop()
	}
	for _, i := range single {
		if err := deleteSingle(items[i].request()); err != nil {
			results[i] = err.Error()
		}
	}
	return results
}
