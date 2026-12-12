// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package addrprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

// DefaultSocket is where the privileged helper answers address probes for the relay.
const DefaultSocket = "/run/dnshived/addr-probe.sock"

const (
	Command      = "probe-address"
	MinWait      = 100 * time.Millisecond
	MaxWait      = 2 * time.Second
	MaxPacket    = 1024
	socketMargin = 50 * time.Millisecond
)

// Request asks the helper to probe one address with ARP or ICMP.
type Request struct {
	Command   string `json:"command"`
	Iface     string `json:"iface"`
	IP        string `json:"ip"`
	Method    string `json:"method"`
	TimeoutMS int    `json:"timeout_ms"`
}

// Reply is the helper's answer.
type Reply struct {
	OK    bool   `json:"ok"`
	InUse bool   `json:"in_use"`
	Error string `json:"error,omitempty"`
}

// Client hands probes to the privileged helper over its probe socket.
type Client struct {
	Path string
}

func (s Client) Probe(ctx context.Context, method, iface string, ip [4]byte) (bool, error) {
	wait := MaxWait
	deadline, ok := ctx.Deadline()
	if ok {
		wait = time.Until(deadline)
	} else {
		deadline = time.Now().Add(wait)
	}
	if wait < MinWait+socketMargin {
		return false, errors.New("no time left for a probe through the helper")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", s.Path)
	if err != nil {
		return false, fmt.Errorf("probe socket: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return false, err
	}
	req := Request{Command: Command, Iface: iface, IP: netip.AddrFrom4(ip).String(), Method: method,
		TimeoutMS: int(min(wait-socketMargin, MaxWait) / time.Millisecond)}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return false, fmt.Errorf("probe socket: %w", err)
	}
	var rep Reply
	if err := json.NewDecoder(io.LimitReader(conn, MaxPacket)).Decode(&rep); err != nil {
		return false, fmt.Errorf("probe socket: no answer: %w", err)
	}
	if !rep.OK {
		return false, fmt.Errorf("helper refused the probe: %s", rep.Error)
	}
	return rep.InUse, nil
}
