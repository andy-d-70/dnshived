// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func rebindAnswer(t *testing.T, addrs ...string) []byte {
	t.Helper()
	name, err := encodeName("www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte{0, 1, 0x81, 0x80, 0, 1, 0, byte(len(addrs)), 0, 0, 0, 0}
	msg = append(append(msg, name...), 0, 1, 0, 1)
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		typ := byte(1)
		if a.Is6() {
			typ = 28
		}
		msg = append(msg, 0xC0, 12, 0, typ, 0, 1, 0, 0, 0, 60)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(a.AsSlice())))
		msg = append(msg, a.AsSlice()...)
	}
	return msg
}

func TestHasPrivateAnswer(t *testing.T) {
	for _, s := range []string{"10.0.0.1", "172.16.5.5", "192.168.1.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:192.168.1.1"} {
		if !hasPrivateAnswer(rebindAnswer(t, "93.184.216.34", s)) {
			t.Errorf("%s not seen as private", s)
		}
	}
	if hasPrivateAnswer(rebindAnswer(t, "93.184.216.34", "2606:2800:220:1::1")) {
		t.Error("public addresses seen as private")
	}
	full := rebindAnswer(t, "10.0.0.1")
	for i := range full {
		hasPrivateAnswer(full[:i])
	}
}

func TestRebindBlockedHonoursTheSettings(t *testing.T) {
	old := activeRoutes.Load()
	t.Cleanup(func() { activeRoutes.Store(old) })
	activeRoutes.Store(&routes{domains: map[string][]*upstreamPool{"corp.test": nil}})
	resp := rebindAnswer(t, "10.0.0.1")
	on := &Config{RebindProtection: true, RebindAllow: []string{"Example.org"}}
	for name, want := range map[string]bool{
		"www.example.com":   true,
		"host.example.org.": false,
		"example.org":       false,
		"a.b.corp.test":     false,
		"notexample.org":    true,
	} {
		if got := rebindBlocked(on, resp, name); got != want {
			t.Errorf("%s: blocked %v, want %v", name, got, want)
		}
	}
	if rebindBlocked(&Config{}, resp, "www.example.com") {
		t.Error("blocked although the protection is off")
	}
}

func TestHasPrivateAnswer_ServiceBindingHints(t *testing.T) {
	answer := func(typ, key byte, addr string) []byte {
		name, err := encodeName("www.example.com")
		if err != nil {
			t.Fatal(err)
		}
		a := netip.MustParseAddr(addr).AsSlice()
		rdata := append([]byte{0, 1, 0, 0, key, 0, byte(len(a))}, a...)
		msg := append([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, name...)
		msg = append(msg, 0, typ, 0, 1, 0xC0, 12, 0, typ, 0, 1, 0, 0, 0, 60, 0, byte(len(rdata)))
		return append(msg, rdata...)
	}
	for _, typ := range []byte{typeSVCB, typeHTTPS} {
		if !hasPrivateAnswer(answer(typ, svcParamIPv4Hint, "192.168.1.1")) || !hasPrivateAnswer(answer(typ, svcParamIPv6Hint, "fd00::1")) {
			t.Errorf("type %d: a private hint was not seen", typ)
		}
		if hasPrivateAnswer(answer(typ, svcParamIPv4Hint, "93.184.216.34")) {
			t.Errorf("type %d: a public hint seen as private", typ)
		}
	}
	full := answer(typeHTTPS, svcParamIPv4Hint, "10.0.0.1")
	for i := range full {
		hasPrivateAnswer(full[:i])
	}
}
