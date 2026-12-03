// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"errors"
	"sync"
	"testing"
	"time"

	"dnshived/internal/config"
)

func TestBulkProbing_LeavesDisabledScopesAlone(t *testing.T) {
	t.Parallel()
	in := map[string]config.ScopeConfig{"a": {}, "off": {DNSMasqDisabled: true, ProbeDisabled: true}, "quiet": {ProbeDisabled: true}}
	out, changed, skipped := bulkProbing(in, []string{"a", "off", "quiet", "gone"}, true)
	if len(changed) != 1 || changed[0] != "a" || len(skipped) != 3 || !out["a"].ProbeDisabled || in["a"].ProbeDisabled {
		t.Fatalf("changed %v skipped %v out %+v", changed, skipped, out)
	}
	out, changed, _ = bulkProbing(in, []string{"off", "quiet"}, false)
	if len(changed) != 1 || changed[0] != "quiet" || !out["off"].ProbeDisabled {
		t.Fatalf("on: changed %v out %+v", changed, out)
	}
}

func TestStartProbes_LimitsParallelismAndRefusesASecondRun(t *testing.T) {
	var mu sync.Mutex
	running, peak, total := 0, 0, 0
	release, finished := make(chan struct{}), make(chan int, 1)
	trigger := func(_ NodeConfig, scope string) error {
		mu.Lock()
		running, total = running+1, total+1
		peak = max(peak, running)
		mu.Unlock()
		<-release
		mu.Lock()
		running--
		mu.Unlock()
		if scope == "s0" {
			return errors.New("no answer")
		}
		return nil
	}
	scopes := []string{"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9"}
	if !startProbes([]NodeConfig{{Name: "p"}}, scopes, trigger, func(failed int) { finished <- failed }) {
		t.Fatal("did not start")
	}
	if startProbes(nil, nil, trigger, func(int) {}) {
		t.Error("a second run started beside the first")
	}
	close(release)
	select {
	case failed := <-finished:
		if failed != 1 || total != len(scopes) || peak > probeNowParallel {
			t.Errorf("failed %d total %d peak %d", failed, total, peak)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not finish")
	}
}
