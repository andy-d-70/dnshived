// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package main

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// records counts the records of msg by type and fails on a count that does not match its bytes.
func records(t *testing.T, msg []byte) map[uint16]int {
	t.Helper()
	off, ok := questionEndOffset(msg)
	if !ok {
		t.Fatalf("no question in %x", msg)
	}
	got := map[uint16]int{}
	n := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	for range n {
		end, ok := skipName(msg, off)
		if !ok || end+10 > len(msg) {
			t.Fatalf("record cut off in %x", msg)
		}
		got[binary.BigEndian.Uint16(msg[end:])]++
		off = end + 10 + int(binary.BigEndian.Uint16(msg[end+8:]))
	}
	if off != len(msg) {
		t.Fatalf("%d bytes after %d records in %x", len(msg)-off, n, msg)
	}
	return got
}

func TestLocalRepliesCarryOneOPT(t *testing.T) {
	old := localTable.Load()
	localTable.Store(nil)
	t.Cleanup(func() { localTable.Store(old) })

	q := message(t, "localhost", 0, 0, 0)
	q[2], q[3], q[11] = 0x01, 0, 1
	end, _ := questionEndOffset(q)
	binary.BigEndian.PutUint16(q[end-4:], 15) // MX
	q = append(q[:end], 0, 0, typeOPT, 0x04, 0xD0, 0, 0, 0, 0, 0, 0)

	check := func(via string, out []byte) {
		t.Helper()
		if got := records(t, out); got[typeOPT] != 1 || got[6] != 1 {
			t.Errorf("%s: records %v, want one SOA and one OPT", via, got)
		}
	}

	srv, cli := listenLocal(t, "127.0.0.1"), listenLocal(t, "127.0.0.1")
	processUDPQuery(srv, append([]byte(nil), q...), cli.LocalAddr().(*net.UDPAddr), nil)
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := cli.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	check("UDP", buf[:n])

	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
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
}
