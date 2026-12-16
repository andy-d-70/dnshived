package main

import (
	"net"
	"testing"
	"time"

	"dnshived/internal/dhcpprobe"
)

func TestDHCPDiscover(t *testing.T) {
	oldFn, oldParents := probeRawFn, allowedTrunkParents
	t.Cleanup(func() { probeRawFn, allowedTrunkParents = oldFn, oldParents })
	allowedTrunkParents = map[string]bool{"trunk0": true}
	probeRawFn = func(iface string, _ time.Duration, _ dhcpprobe.Options) (dhcpprobe.Result, error) {
		if iface != "trunk0.15" {
			t.Errorf("iface %s", iface)
		}
		o := dhcpprobe.Offer{ServerID: net.IPv4(10, 15, 0, 1), YourIP: net.IPv4(10, 15, 0, 77)}
		return dhcpprobe.Result{Offers: []dhcpprobe.Offer{o, o, {}}}, nil
	}
	ok := Request{Parent: "trunk0", VLANID: 15, MAC: "02:00:00:00:00:0f"}
	tests := []struct {
		name    string
		change  func(*Request)
		wantErr bool
	}{
		{"one offer per server", func(*Request) {}, false},
		{"parent not allowed", func(r *Request) { r.Parent = "eth0" }, true},
		{"untagged", func(r *Request) { r.VLANID = 0 }, true},
		{"a real device's MAC", func(r *Request) { r.MAC = "00:11:22:33:44:55" }, true},
		{"no MAC", func(r *Request) { r.MAC = "" }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := ok
			tt.change(&req)
			offers, err := dhcpDiscover(req)
			if (err != nil) != tt.wantErr || (!tt.wantErr && len(offers) != 1) {
				t.Fatalf("%+v %v", offers, err)
			}
		})
	}
}
