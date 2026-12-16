package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnshived/internal/dhcpprobe"
)

type fakeVLANProbeHelper struct {
	created, deleted int
	arpErr           error
	onCreate         func()
}

func (f *fakeVLANProbeHelper) CreateInterface(string, int, string) error {
	f.created++
	if f.onCreate != nil {
		f.onCreate()
	}
	return nil
}
func (f *fakeVLANProbeHelper) DeleteInterface(string, int, string) error { f.deleted++; return nil }
func (f *fakeVLANProbeHelper) ARPCheck(_ string, _ int, a []string) ([]string, error) {
	return a[:1], f.arpErr
}

func TestRunVLANProbe(t *testing.T) {
	oldProbe, oldExists, oldSettle := dhcpProbeFn, ifaceExistsFn, vlanProbeSettle
	t.Cleanup(func() { dhcpProbeFn, ifaceExistsFn, vlanProbeSettle = oldProbe, oldExists, oldSettle })
	vlanProbeSettle = 0
	dhcpProbeFn = func(iface string, _ time.Duration, o dhcpprobe.Options) (dhcpprobe.Result, error) {
		if iface != "trunk0.120" || len(o.Request) == 0 {
			t.Errorf("iface %s request %v", iface, o.Request)
		}
		offer := dhcpprobe.Offer{ServerID: net.IPv4(10, 0, 0, 1), YourIP: net.IPv4(10, 0, 0, 7), Options: map[uint8][]byte{15: []byte("lan")}}
		return dhcpprobe.Result{Offers: []dhcpprobe.Offer{offer, offer}}, nil
	}
	missing := func(string) (*net.Interface, error) { return nil, errors.New("no such interface") }
	present := func(string) (*net.Interface, error) { return &net.Interface{}, nil }
	known := filepath.Join(t.TempDir(), "known.json")
	req := vlanProbeRequest{VLANID: 120, Discover: true}

	t.Run("a temporary interface is removed", func(t *testing.T) {
		ifaceExistsFn = missing
		h := &fakeVLANProbeHelper{}
		resp, err := runVLANProbe(h, known, "trunk0", req)
		if err != nil || len(resp.Offers) != 1 || resp.Offers[0].Server != "10.0.0.1" || h.created != 1 || h.deleted != 1 {
			t.Fatalf("%+v %v %+v", resp, err, h)
		}
	})
	t.Run("an existing interface is left alone", func(t *testing.T) {
		ifaceExistsFn = present
		h := &fakeVLANProbeHelper{}
		if _, err := runVLANProbe(h, known, "trunk0", req); err != nil || h.created != 0 || h.deleted != 0 {
			t.Fatalf("%v %+v", err, h)
		}
	})
	t.Run("removed after a failure too", func(t *testing.T) {
		ifaceExistsFn = missing
		h := &fakeVLANProbeHelper{arpErr: errors.New("boom")}
		if _, err := runVLANProbe(h, known, "trunk0", vlanProbeRequest{VLANID: 120, ARP: []string{"10.0.0.250"}}); err == nil || h.deleted != 1 {
			t.Fatalf("%v %+v", err, h)
		}
	})
	t.Run("kept when a scope claimed it meanwhile", func(t *testing.T) {
		ifaceExistsFn = missing
		path := filepath.Join(t.TempDir(), "known.json")
		h := &fakeVLANProbeHelper{onCreate: func() {
			if err := os.WriteFile(path, []byte(`{"trunk0.120":{"parent":"trunk0","vlan_id":120}}`), 0o600); err != nil {
				t.Error(err)
			}
		}}
		if _, err := runVLANProbe(h, path, "trunk0", req); err != nil || h.deleted != 0 {
			t.Fatalf("%v %+v", err, h)
		}
	})
}

func TestRunVLANProbeCapsTheAnswers(t *testing.T) {
	oldProbe, oldExists := dhcpProbeFn, ifaceExistsFn
	t.Cleanup(func() { dhcpProbeFn, ifaceExistsFn = oldProbe, oldExists })
	ifaceExistsFn = func(string) (*net.Interface, error) { return &net.Interface{}, nil }
	dhcpProbeFn = func(string, time.Duration, dhcpprobe.Options) (dhcpprobe.Result, error) {
		var res dhcpprobe.Result
		for i := 0; i < 500; i++ {
			res.Offers = append(res.Offers, dhcpprobe.Offer{ServerID: net.IPv4(10, 1, byte(i>>8), byte(i)), YourIP: net.IPv4(10, 0, 0, 7)})
		}
		return res, nil
	}
	resp, err := runVLANProbe(&fakeVLANProbeHelper{}, filepath.Join(t.TempDir(), "known.json"), "trunk0", vlanProbeRequest{VLANID: 120, Discover: true})
	if err != nil || len(resp.Offers) != maxVLANProbeOffers {
		t.Fatalf("%d offers, %v", len(resp.Offers), err)
	}
}
