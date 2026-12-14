// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"dnsrelay/dnsanswer"
)

// A CNAME held here that points elsewhere is answered with the target's addresses, asked of the resolver.
func TestAliasIsFollowedOnTheWire(t *testing.T) {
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
	old := localTable.Load()
	localTable.Store(tab)
	t.Cleanup(func() { forwardWG.Wait(); localTable.Store(old) })
	q := message(t, "alias.home.lan", 0, 0, 0)
	q[2], q[3] = 0x01, 0
	check := func(via string, out []byte) {
		t.Helper()
		if len(out) < 12 || out[3]&0xf != 0 || binary.BigEndian.Uint16(out[6:]) != 2 || binary.BigEndian.Uint16(out) != 7 {
			t.Fatalf("%s answer %x", via, out)
		}
	}

	srv, cli := listenLocal(t, "127.0.0.1"), listenLocal(t, "127.0.0.1")
	buf := make([]byte, 1500)
	// The first asks the resolver, the second is served from the cache.
	for range 2 {
		processUDPQuery(srv, append([]byte(nil), q...), cli.LocalAddr().(*net.UDPAddr), nil)
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := cli.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		check("UDP", buf[:n])
	}

	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleTCPConn(server, 0, nil)
	}()
	defer func() { client.Close(); <-done }()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write(append([]byte{0, byte(len(q))}, q...)); err != nil {
		t.Fatal(err)
	}
	var size [2]byte
	if _, err := io.ReadFull(client, size[:]); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(client, out); err != nil {
		t.Fatal(err)
	}
	check("TCP", out)

	norec := append([]byte(nil), q...)
	norec[2] = 0
	if _, follow := newAliasQuery(out, norec, nil); follow {
		t.Error("followed without recursion desired")
	}
}
