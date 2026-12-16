package main

import (
	"dnshived/internal/probehelper"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

type fakeVLANProbeHelper struct {
	created, deleted int
	arpErr           error
	onCreate         func()
}

func (f *fakeVLANProbeHelper) DHCPDiscover(parent string, vlanID int, mac string, params []byte) ([]probehelper.DHCPOffer, error) {
	if parent != "trunk0" || vlanID != 120 || mac == "" || len(params) == 0 {
		return nil, fmt.Errorf("unexpected discover: %s %d %q %v", parent, vlanID, mac, params)
	}
	return []probehelper.DHCPOffer{{Server: "10.0.0.1", Offered: "10.0.0.7", Options: map[uint8][]byte{15: []byte("lan")}}}, nil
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
	oldExists, oldSettle := ifaceExistsFn, vlanProbeSettle
	t.Cleanup(func() { ifaceExistsFn, vlanProbeSettle = oldExists, oldSettle })
	vlanProbeSettle = 0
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
