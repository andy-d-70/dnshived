package main

import (
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"dnshived/internal/probehelper"
)

type hookVLANHelper struct{ discover func() }

func (h hookVLANHelper) CreateInterface(string, int, string) error        { return nil }
func (h hookVLANHelper) DeleteInterface(string, int, string) error        { return nil }
func (h hookVLANHelper) ARPCheck(string, int, []string) ([]string, error) { return nil, nil }
func (h hookVLANHelper) DHCPDiscover(string, int, string, []byte) ([]probehelper.DHCPOffer, error) {
	h.discover()
	return nil, nil
}

func TestSweepLeavesTheInterfaceOfARunningVLANProbe(t *testing.T) {
	var deleted int
	del := func() error { deleted++; return nil }
	h := hookVLANHelper{discover: func() {
		if busy, _ := deleteUnlessProbing(vlanKey("trunk-sweep", 120), del); !busy || deleted != 0 {
			t.Error("the sweep deleted the interface under a running probe")
		}
		if busy, _ := deleteUnlessProbing(vlanKey("trunk-sweep", 121), del); busy || deleted != 1 {
			t.Error("another VLAN was held back too")
		}
	}}
	if _, err := runVLANProbe(h, filepath.Join(t.TempDir(), "known.json"), "trunk-sweep", vlanProbeRequest{VLANID: 120, Discover: true}); err != nil {
		t.Fatal(err)
	}
	if busy, _ := deleteUnlessProbing(vlanKey("trunk-sweep", 120), del); busy {
		t.Fatal("the VLAN stayed held after the probe")
	}
}

func TestVLANProbeGoesBeforeQueuedProbes(t *testing.T) {
	const trunk = "trunk-prio"
	var mu sync.Mutex
	var order []string
	add := func(s string) { mu.Lock(); order = append(order, s); mu.Unlock() }
	running, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		probeScheduler.Submit(trunk, false, func() { close(running); <-release; add("running") })
	}()
	<-running
	go func() {
		defer wg.Done()
		probeScheduler.Submit(trunk, false, func() { add("scheduled") })
	}()
	time.Sleep(50 * time.Millisecond)
	go func() {
		defer wg.Done()
		h := hookVLANHelper{discover: func() { add("manual") }}
		if _, err := runVLANProbe(h, filepath.Join(t.TempDir(), "known.json"), trunk, vlanProbeRequest{VLANID: 120, Discover: true}); err != nil {
			t.Error(err)
		}
	}()
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if want := []string{"running", "manual", "scheduled"}; !slices.Equal(order, want) {
		t.Fatalf("order %q, want %q", order, want)
	}
}

func TestSecondVLANProbeWaitsItsTurn(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	req := vlanProbeRequest{VLANID: 120, Discover: true}
	known := filepath.Join(t.TempDir(), "known.json")
	first := make(chan error, 1)
	go func() {
		_, err := runVLANProbe(hookVLANHelper{discover: func() { close(started); <-release }}, known, "trunk-a", req)
		first <- err
	}()
	<-started
	second := make(chan error, 1)
	go func() {
		_, err := runVLANProbe(hookVLANHelper{discover: func() {}}, known, "trunk-b", req)
		second <- err
	}()
	select {
	case err := <-second:
		t.Fatalf("the second probe did not wait: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err1, err2 := <-first, <-second; err1 != nil || err2 != nil {
		t.Fatalf("%v, %v", err1, err2)
	}
}
