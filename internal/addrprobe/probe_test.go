// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package addrprobe

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestICMP_UnprivilegedLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	inUse, err := ICMP(ctx, [4]byte{127, 0, 0, 1})
	if errors.Is(err, ErrICMPNotPermitted) {
		t.Skip("this host forbids unprivileged ICMP sockets")
	}
	if err != nil || !inUse {
		t.Fatalf("127.0.0.1 answers a ping from an unprivileged socket: %v %v", inUse, err)
	}
}

func TestICMP_CancelEndsWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	inUse, err := ICMP(ctx, [4]byte{192, 0, 2, 1})
	if errors.Is(err, ErrICMPNotPermitted) {
		t.Skip("this host forbids unprivileged ICMP sockets")
	}
	if inUse || time.Since(start) > time.Second {
		t.Fatalf("a cancelled probe returns at once without a claim: %v %v after %s", inUse, err, time.Since(start))
	}
}

func fakeHelper(t *testing.T, answer func(Request) Reply) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "probe.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var req Request
			if json.NewDecoder(c).Decode(&req) == nil {
				_ = json.NewEncoder(c).Encode(answer(req))
			}
			c.Close()
		}
	}()
	return path
}

func TestClient(t *testing.T) {
	var got Request
	path := fakeHelper(t, func(r Request) Reply { got = r; return Reply{OK: true, InUse: r.IP == "10.0.0.5"} })
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	inUse, err := Client{Path: path}.Probe(ctx, MethodARP, "ens19.42", [4]byte{10, 0, 0, 5})
	if err != nil || !inUse {
		t.Fatalf("in use: %v %v", inUse, err)
	}
	if got.Command != Command || got.Iface != "ens19.42" || got.Method != MethodARP || got.TimeoutMS <= 0 || got.TimeoutMS > 500 {
		t.Fatalf("request %+v", got)
	}
}

func TestClient_Errors(t *testing.T) {
	refused := fakeHelper(t, func(Request) Reply { return Reply{Error: "address is not on the interface's networks"} })
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := (Client{Path: refused}).Probe(ctx, MethodARP, "x", [4]byte{10, 0, 0, 5}); err == nil || !strings.Contains(err.Error(), "not on the interface") {
		t.Fatalf("a refusal is an error with the helper's reason: %v", err)
	}
	if _, err := (Client{Path: filepath.Join(t.TempDir(), "none.sock")}).Probe(ctx, MethodARP, "x", [4]byte{10, 0, 0, 5}); err == nil {
		t.Fatal("a missing helper is an error, never a silent 'free'")
	}
	short, c2 := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer c2()
	if _, err := (Client{Path: refused}).Probe(short, MethodARP, "x", [4]byte{10, 0, 0, 5}); err == nil {
		t.Fatal("too little time left is an error")
	}
}
