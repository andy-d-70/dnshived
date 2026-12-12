// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"dnshived/internal/config"
)

func TestFormReachTargets(t *testing.T) {
	if got := formReachTargets(url.Values{"psk": {""}}); got != nil {
		t.Fatalf("form without the field: got %v, want nil (keep)", *got)
	}
	got := formReachTargets(url.Values{"reach_targets": {"  \r\n"}})
	if got == nil || len(*got) != 0 {
		t.Fatalf("emptied field: got %v, want an empty list (clear)", got)
	}
	got = formReachTargets(url.Values{"reach_targets": {"10.0.0.1\r\n 10.0.1.1 \n\n10.0.2.1\n"}})
	if got == nil || strings.Join(*got, ",") != "10.0.0.1,10.0.1.1,10.0.2.1" {
		t.Fatalf("lines: got %v", got)
	}
}

func TestPushPayloadCarriesReachTargets(t *testing.T) {
	b, _ := json.Marshal(clusterPushPayloadNoBase(config.Cluster{}))
	if !strings.Contains(string(b), `"reach_targets":[]`) {
		t.Fatalf("a config without targets must send an empty list so a commit clears them: %s", b)
	}
	b, _ = json.Marshal(clusterPushPayloadNoBase(config.Cluster{ReachTargets: []string{"10.0.0.1"}}))
	if !strings.Contains(string(b), `"reach_targets":["10.0.0.1"]`) {
		t.Fatalf("targets missing: %s", b)
	}
	b, _ = json.Marshal(configPushPayload{})
	if strings.Contains(string(b), "reach_targets") {
		t.Fatalf("a payload that does not set targets must leave the field out: %s", b)
	}
}

func TestDiffClusterFieldsReachTargets(t *testing.T) {
	d := diffClusterFields(config.Cluster{}, config.Cluster{ReachTargets: []string{"10.0.0.1"}})
	for _, e := range d {
		if e.Label == "reach_targets" {
			return
		}
	}
	t.Fatalf("no reach_targets entry in %v", d)
}

func TestReachSummary(t *testing.T) {
	rows := []statusRow{
		{Nickname: "core-3", Status: nodeStatus{Role: "core-3", ReachTargets: &nodeReach{Targets: []nodeReachTarget{
			{Addr: "10.0.0.1", Up: true}, {Addr: "10.0.1.1", Up: false, LastError: "no answer"}, {Addr: "10.0.2.1", Up: true}}}}},
		{Nickname: "core-1", Status: nodeStatus{Role: "core-1", ReachTargets: &nodeReach{Targets: []nodeReachTarget{
			{Addr: "10.0.9.1", Up: true, Default: true}}}}},
		{Nickname: "core-2", Status: nodeStatus{Role: "core-2"}},
		{Nickname: "probe", Status: nodeStatus{Role: "probe"}},
		{Node: NodeConfig{Name: "core-4"}, FetchError: "timeout"},
	}
	line, tip := reachSummary(rows)
	if want := "core-1: 1 of 1 reached · core-2: - · core-3: 2 of 3 · core-4: no answer"; line != want {
		t.Fatalf("line\n got %q\nwant %q", line, want)
	}
	for _, want := range []string{"core-3 does not reach 10.0.1.1: no answer", "core-2: no data (older version)", "core-4: not reachable", "3 of its last 5"} {
		if !strings.Contains(tip, want) {
			t.Errorf("tip lacks %q: %q", want, tip)
		}
	}
	if strings.Contains(line, "probe") {
		t.Errorf("probe host listed: %q", line)
	}
	if l, _ := reachSummary(nil); l != "" {
		t.Errorf("no rows: %q", l)
	}
}
