// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"dnsrelay/dnsanswer"
)

// A CNAME held here that points elsewhere is answered with the target's addresses, asked of the resolver.
func TestAliasIsFollowed(t *testing.T) {
	up := listenLocal(t, "127.0.0.1")
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := up.ReadFromUDP(buf)
			if err != nil {
				return
			}
			end, ok := questionEndOffset(buf[:n])
			if !ok {
				continue
			}
			resp := append([]byte(nil), buf[:end]...)
			resp[2], resp[3] = 0x81, 0x80
			binary.BigEndian.PutUint16(resp[6:], 1)
			clear(resp[8:12])
			resp = append(resp, aliasRR([]byte{0xc0, 12}, 1, []byte{192, 0, 2, 7})...)
			_, _ = up.WriteToUDP(resp, from)
		}
	}()
	usePool(t, up.LocalAddr().(*net.UDPAddr))
	setCfg(t, func(c *Config) { c.Timeout = Duration(time.Second) })
	b := dnsanswer.NewBuilder()
	_ = b.AddZone("home.lan", false)
	_ = b.Add(dnsanswer.RR{Owner: "alias.home.lan", Type: typeCNAME, TTL: 60, RData: wireName(t, "www.example.com")})
	tab, err := b.Build(1, 60)
	if err != nil {
		t.Fatal(err)
	}
	q := message(t, "alias.home.lan", 0, 0, 0)
	q[2], q[3] = 0x01, 0
	local, st := tab.Respond(q, nil, false)
	if st != dnsanswer.Alias {
		t.Fatalf("status %d", st)
	}
	a, follow := newAliasQuery(local, q, nil)
	if !follow || a.name != "www.example.com" {
		t.Fatalf("target %q %v", a.name, follow)
	}
	out := completeAlias(local, q, a.ask(false))
	if out[3]&0xf != 0 || binary.BigEndian.Uint16(out[6:]) != 2 || binary.BigEndian.Uint16(out) != 7 {
		t.Fatalf("answer %x", out)
	}
	q[2] = 0
	if _, follow := newAliasQuery(local, q, nil); follow {
		t.Error("followed without recursion desired")
	}
}
