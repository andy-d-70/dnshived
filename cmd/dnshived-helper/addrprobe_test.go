// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"dnshived/internal/addrprobe"
)

func vlanNets(iface string) (*net.Interface, []netip.Prefix, error) {
	if iface != "ens19.42" {
		return nil, nil, errors.New("no such interface")
	}
	return &net.Interface{Name: iface, Index: 7}, []netip.Prefix{netip.MustParsePrefix("192.168.10.22/24"), netip.MustParsePrefix("10.9.9.9/32")}, nil
}

func TestCheckProbeTarget(t *testing.T) {
	for _, tc := range []struct {
		iface, ip string
		ok        bool
	}{
		{"ens19.42", "192.168.10.105", true},
		{"ens19.42", "192.168.10.22", false},
		{"ens19.42", "192.168.10.0", false},
		{"ens19.42", "192.168.10.255", false},
		{"ens19.42", "192.168.11.5", false},
		{"ens19.42", "10.9.9.9", false},
		{"ens19.42", "8.8.8.8", false},
		{"ens19.42", "fd00::1", false},
		{"ens19.43", "192.168.10.105", false},
		{"ens19.42; rm", "192.168.10.105", false},
		{"averyveryverylongname0", "192.168.10.105", false},
	} {
		_, _, err := checkProbeTarget(tc.iface, tc.ip, vlanNets)
		if (err == nil) != tc.ok {
			t.Errorf("%s %s: err %v, want ok=%v", tc.iface, tc.ip, err, tc.ok)
		}
	}
}

func TestProbeAddress(t *testing.T) {
	var ran []string
	run := func(ctx context.Context, method string, ifi *net.Interface, ip [4]byte) (bool, error) {
		if ifi == nil || ifi.Name != "ens19.42" {
			t.Errorf("probe got interface %v, want the one looked up", ifi)
		}
		dl, _ := ctx.Deadline()
		if time.Until(dl) > addrprobe.MaxWait {
			t.Errorf("timeout not clamped: %s", time.Until(dl))
		}
		ran = append(ran, method)
		return ip == [4]byte{192, 168, 10, 105}, nil
	}
	req := addrprobe.Request{Command: addrprobe.Command, Iface: "ens19.42", IP: "192.168.10.105", Method: addrprobe.MethodARP, TimeoutMS: 60000}
	if rep := probeAddress(req, time.Now(), vlanNets, run); !rep.OK || !rep.InUse {
		t.Fatalf("%+v", rep)
	}
	for _, bad := range []addrprobe.Request{
		{Command: "restart-relay", Iface: "ens19.42", IP: "192.168.10.105", Method: addrprobe.MethodARP},
		{Command: addrprobe.Command, Iface: "ens19.42", IP: "192.168.10.105", Method: "both"},
		{Command: addrprobe.Command, Iface: "ens19.42", IP: "8.8.8.8", Method: addrprobe.MethodICMP},
	} {
		if rep := probeAddress(bad, time.Now(), vlanNets, run); rep.OK {
			t.Errorf("%+v must be refused", bad)
		}
	}
	if len(ran) != 1 {
		t.Fatalf("a refused request never probes: %v", ran)
	}
}

func TestProbeWaitCountsFromArrival(t *testing.T) {
	received := time.Now()
	slowNets := func(iface string) (*net.Interface, []netip.Prefix, error) {
		time.Sleep(80 * time.Millisecond)
		return vlanNets(iface)
	}
	run := func(ctx context.Context, _ string, _ *net.Interface, _ [4]byte) (bool, error) {
		<-ctx.Done()
		return false, nil
	}
	req := addrprobe.Request{Command: addrprobe.Command, Iface: "ens19.42", IP: "192.168.10.105", Method: addrprobe.MethodARP, TimeoutMS: 200}
	probeAddress(req, received, slowNets, run)
	if late := time.Since(received) - 200*time.Millisecond; late > 20*time.Millisecond {
		t.Fatalf("answer %s after the requested wait; the interface lookup must count against it", late)
	}
}

func roundTrip(t *testing.T, lim *probeLimiter, body string) addrprobe.Reply {
	t.Helper()
	c, s := net.Pipe()
	go handleProbeConn(s, lim, vlanNets)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(body + "\n")); err != nil {
		t.Fatal(err)
	}
	var rep addrprobe.Reply
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	c.Close()
	return rep
}

func TestHandleProbeConn(t *testing.T) {
	old := probeRunner
	probeRunner = func(context.Context, string, *net.Interface, [4]byte) (bool, error) { return false, nil }
	t.Cleanup(func() { probeRunner = old })
	lim := &probeLimiter{tokens: probeBurst, last: time.Now()}
	if rep := roundTrip(t, lim, `{"command":"probe-address","iface":"ens19.42","ip":"192.168.10.105","method":"icmp","timeout_ms":200}`); !rep.OK || rep.InUse {
		t.Fatalf("%+v", rep)
	}
	if rep := roundTrip(t, lim, `{"command":"probe-address","iface":"ens19.42","ip":"192.168.10.105","method":"icmp","scope":"x"}`); rep.OK || rep.Error != "invalid request" {
		t.Fatalf("unknown fields are refused: %+v", rep)
	}
}

func TestProbeLimiter(t *testing.T) {
	now := time.Now()
	lim := &probeLimiter{tokens: probeBurst, last: now}
	n := 0
	for lim.allow(now) {
		n++
	}
	if n != probeBurst {
		t.Fatalf("burst %d", n)
	}
	if !lim.allow(now.Add(time.Second / probeRate)) {
		t.Fatal("tokens come back at the rate")
	}
	if rep := roundTrip(t, &probeLimiter{last: now}, `{"command":"probe-address"}`); !strings.Contains(rep.Error, "rate") {
		t.Fatalf("an empty bucket refuses: %+v", rep)
	}
}

func TestRelayInterfaces(t *testing.T) {
	path := t.TempDir() + "/relay.json"
	r := &relayInterfaces{path: path}
	if r.has("ens19.42") {
		t.Fatal("without a relay config no interface is allowed")
	}
	if err := os.WriteFile(path, []byte(`{"server_addr":"127.0.0.21:67","client_interfaces":[{"name":"ens19.42","giaddr":"192.168.10.22"}]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if !r.has("ens19.42") || r.has("ens18") {
		t.Fatal("only the relay's client interfaces are allowed (never management or trunk)")
	}
	if err := os.WriteFile(path, []byte(`{"client_interfaces":[{"name":"ens19.43"}]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(path, future, future)
	if r.has("ens19.42") || !r.has("ens19.43") {
		t.Fatal("a changed relay config is read again")
	}
	if err := os.WriteFile(path, []byte(`{not json`), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, future.Add(time.Minute), future.Add(time.Minute))
	if r.has("ens19.43") {
		t.Fatal("an unreadable relay config allows nothing")
	}
}
