package main

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestARPCheck(t *testing.T) {
	oldFn := arpFn
	t.Cleanup(func() { arpFn = oldFn; refreshAllowedTrunkParents(nil) })
	refreshAllowedTrunkParents(map[string]bool{"trunk0": true})
	arpFn = func(_ context.Context, iface string, ip [4]byte) (bool, error) {
		if iface != "trunk0.120" {
			return false, errors.New("wrong interface " + iface)
		}
		if ip[3] == 99 {
			return false, errors.New("socket failed")
		}
		return ip[3] == 250, nil
	}
	tests := []struct {
		name    string
		req     Request
		want    []string
		wantErr bool
	}{
		{"one in use", Request{Parent: "trunk0", VLANID: 120, Addrs: []string{"10.0.0.250", "10.0.0.251"}}, []string{"10.0.0.250"}, false},
		{"all free", Request{Parent: "trunk0", VLANID: 120, Addrs: []string{"10.0.0.251"}}, nil, false},
		{"a failed check is not free", Request{Parent: "trunk0", VLANID: 120, Addrs: []string{"10.0.0.99"}}, nil, true},
		{"parent not allowed", Request{Parent: "eth9", VLANID: 120, Addrs: []string{"10.0.0.1"}}, nil, true},
		{"untagged", Request{Parent: "trunk0", Addrs: []string{"10.0.0.1"}}, nil, true},
		{"no addresses", Request{Parent: "trunk0", VLANID: 120}, nil, true},
		{"too many", Request{Parent: "trunk0", VLANID: 120, Addrs: make([]string, 17)}, nil, true},
		{"not an address", Request{Parent: "trunk0", VLANID: 120, Addrs: []string{"x"}}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := arpCheck(tt.req)
			if (err != nil) != tt.wantErr || !slices.Equal(got, tt.want) {
				t.Fatalf("got %v, err %v", got, err)
			}
		})
	}
}
