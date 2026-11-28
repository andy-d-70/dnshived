// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package dhcprelay

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"os/user"
	"strconv"
	"time"

	"dnshived/internal/dhcpserver"
	"dnshived/internal/unixsock"
)

// DefaultLeaseSocket is the lease sync socket of the relay on a standard install.
const DefaultLeaseSocket = "/run/dnshived-relay/relay-leases.sock"

const (
	maxLeaseRequest = 16 << 20
	exchangeTimeout = 5 * time.Second
)

// LeaseSyncRequest is one sync round from the daemon.
type LeaseSyncRequest struct {
	Command string                `json:"command"`
	In      dhcpserver.ExchangeIn `json:"in"`
}

// LeaseSyncReply is the relay's answer; Active is false while the relay answers no scope itself.
type LeaseSyncReply struct {
	OK     bool                   `json:"ok"`
	Error  string                 `json:"error,omitempty"`
	Active bool                   `json:"active"`
	Out    dhcpserver.ExchangeOut `json:"out"`
}

// applyLeaseSocket opens, moves or closes the lease sync socket to match cfg.
func (r *Relay) applyLeaseSocket(cfg Config) {
	if cfg.LeaseSocket == r.leaseSockPath && (r.leaseSock != nil) == (cfg.LeaseSocket != "") {
		return
	}
	if r.leaseSock != nil {
		r.leaseSock.Close()
		r.leaseSock = nil
	}
	r.leaseSockPath = cfg.LeaseSocket
	if cfg.LeaseSocket == "" {
		return
	}
	allow := []uint32{0}
	if u, err := user.Lookup("dnshived"); err == nil {
		if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			allow = append(allow, uint32(uid))
		}
	}
	srv, err := unixsock.Listen(cfg.LeaseSocket, 0o660, unixsock.Limits{
		MaxConns: 2, Deadline: 2 * exchangeTimeout, MaxRequest: maxLeaseRequest, DrainTimeout: exchangeTimeout, AllowUIDs: allow,
	})
	if err != nil {
		log.Printf("[RELAY] [LOCAL] WARNING lease sync socket %s: %v; leases of locally answered scopes are not shared with the cluster", cfg.LeaseSocket, err)
		return
	}
	r.leaseSock = srv
	go srv.Serve(r.serveLeaseSync, func(peer unixsock.Peer, err error) {
		log.Printf("[RELAY] [LOCAL] lease sync connection refused from %s: %v", peer, err)
	})
}

func (r *Relay) serveLeaseSync(conn net.Conn) {
	var req LeaseSyncRequest
	var resp LeaseSyncReply
	if err := json.NewDecoder(io.LimitReader(conn, maxLeaseRequest)).Decode(&req); err != nil || req.Command != "sync" {
		resp.Error = "invalid request"
	} else {
		resp = r.leaseSync(req.In)
	}
	if body, err := json.Marshal(resp); err == nil {
		_, _ = conn.Write(append(body, '\n'))
	}
}

func (r *Relay) leaseSync(in dhcpserver.ExchangeIn) LeaseSyncReply {
	ls, sh := r.local.Load(), r.shadow.Load()
	if ls == nil && sh == nil {
		return LeaseSyncReply{OK: true}
	}
	var out dhcpserver.ExchangeOut
	if ls != nil {
		ctx, cancel := context.WithTimeout(context.Background(), exchangeTimeout)
		defer cancel()
		var err error
		if out, err = ls.run.srv.Exchange(ctx, in); err != nil {
			return LeaseSyncReply{Error: err.Error()}
		}
	}
	if sh != nil {
		have := sh.syncShadow(in)
		if ls == nil || have < out.Have {
			out.Have = have
		}
	}
	return LeaseSyncReply{OK: true, Active: true, Out: out}
}
