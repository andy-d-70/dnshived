// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"strings"
	"testing"
)

// The web offers the cluster's names for interfaces; a manual probe given one must run on this host's NIC.
func TestManualProbeTakesTheClustersInterfaceNames(t *testing.T) {
	cfg := &ProbeConfig{MgmtInterface: "ens18", TrunkParents: []string{"ens19"}, InterfaceMap: map[string]string{"trunk1": "ens19"}}
	list := []ManualProbe{{Name: "a", Interface: "mgmt"}, {Name: "b", Interface: "trunk1", VLANID: 10}, {Name: "c", Interface: "ens19", VLANID: 11}}
	if err := validateManualProbes(cfg, list); err != nil {
		t.Fatal(err)
	}
	cfg.ManualProbes = list
	var got []string
	for _, m := range cfg.manualProbeList() {
		got = append(got, m.iface())
	}
	if want := "ens18 ens19.10 ens19.11"; strings.Join(got, " ") != want {
		t.Errorf("interfaces %v, want %s", got, want)
	}
	err := validateManualProbes(cfg, []ManualProbe{{Name: "x", Interface: "trunk9"}})
	if err == nil || !strings.Contains(err.Error(), "ens19") {
		t.Errorf("refusal should name what is served: %v", err)
	}
}

func TestManualProbeWithoutAnInterfaceMap(t *testing.T) {
	cfg := &ProbeConfig{MgmtInterface: "ens18", TrunkParents: []string{"ens19"}}
	if got := cfg.manualParent("trunk1"); got != "ens19" {
		t.Errorf("trunk1 -> %s", got)
	}
	cfg.TrunkParents = []string{"ens19", "ens20"}
	if got := cfg.manualParent("trunk1"); got != "trunk1" {
		t.Errorf("with two trunks nothing is guessed, got %s", got)
	}
}
